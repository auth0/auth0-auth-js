import { expect, test, describe, afterAll, afterEach, beforeAll, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { ServerClient } from '../server-client.js';
import { generateToken, jwks } from '../test-utils/tokens.js';
import { DefaultStateStore } from '../test-utils/default-state-store.js';
import { DefaultTransactionStore } from '../test-utils/default-transaction-store.js';
import { DefaultAnonymousStore } from '../test-utils/default-anonymous-store.js';
import { SessionExpiredError } from '../errors.js';
import type { StateData } from '../types.js';
import { fingerprintRefreshToken, getRefreshTokenAudience } from '../state/utils.js';
import {
  MfaListAuthenticatorsError,
  MfaEnrollmentError,
  MfaChallengeError,
  MfaVerifyError,
  isMfaRequiredError,
} from '@auth0/auth0-auth-js';

const domain = 'auth0.local';
const clientId = 'test-client-id';
const clientSecret = 'test-client-secret';
const mfaToken = 'test-mfa-token';

let idToken: string;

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

const buildOpenIdConfiguration = (customDomain: string) => ({
  issuer: `https://${customDomain}/`,
  authorization_endpoint: `https://${customDomain}/authorize`,
  token_endpoint: `https://${customDomain}/custom/token`,
  end_session_endpoint: `https://${customDomain}/logout`,
  pushed_authorization_request_endpoint: `https://${customDomain}/pushed-authorize`,
  jwks_uri: `https://${customDomain}/.well-known/jwks.json`,
});

const restHandlers = [
  http.get(`https://${domain}/.well-known/openid-configuration`, () => {
    return HttpResponse.json(buildOpenIdConfiguration(domain));
  }),

  http.get(`https://${domain}/.well-known/jwks.json`, () => {
    return HttpResponse.json({ keys: jwks });
  }),

  // MFA: List authenticators
  http.get(`https://${domain}/mfa/authenticators`, ({ request }) => {
    const authHeader = request.headers.get('Authorization');
    if (authHeader !== `Bearer ${mfaToken}`) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }
    return HttpResponse.json(mockAuthenticators);
  }),

  // MFA: Enroll authenticator
  http.post(`https://${domain}/mfa/associate`, async ({ request }) => {
    const authHeader = request.headers.get('Authorization');
    if (authHeader !== `Bearer ${mfaToken}`) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }

    const body = (await request.json()) as { authenticator_types: string[] };
    if (body.authenticator_types[0] === 'otp') {
      return HttpResponse.json({
        authenticator_type: 'otp',
        secret: 'JBSWY3DPEHPK3PXP',
        barcode_uri: 'otpauth://totp/Test:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Test',
      });
    }

    return HttpResponse.json(
      { error: 'unsupported_authenticator_type', error_description: 'Unsupported type' },
      { status: 400 }
    );
  }),

  // MFA: Challenge authenticator
  http.post(`https://${domain}/mfa/challenge`, async ({ request }) => {
    const body = (await request.json()) as { mfa_token?: string; challenge_type: string };

    if (body.mfa_token !== mfaToken) {
      return HttpResponse.json({ error: 'invalid_token', error_description: 'Invalid MFA token' }, { status: 401 });
    }

    if (body.challenge_type === 'otp') {
      return HttpResponse.json({ challenge_type: 'otp' });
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

  // MFA: Verify (token endpoint — openid-client uses the discovered token_endpoint)
  http.post(`https://${domain}/custom/token`, async ({ request }) => {
    const body = await request.formData();
    const mfaTokenValue = body.get('mfa_token') as string;
    const grantType = body.get('grant_type') as string;
    const otp = body.get('otp') as string | null;

    if (mfaTokenValue !== mfaToken) {
      return HttpResponse.json(
        { error: 'invalid_grant', error_description: 'Malformed mfa_token' },
        { status: 403 }
      );
    }

    if (grantType === 'http://auth0.com/oauth/grant-type/mfa-otp') {
      if (otp !== '123456') {
        return HttpResponse.json(
          { error: 'invalid_grant', error_description: 'Invalid otp' },
          { status: 403 }
        );
      }

      return HttpResponse.json({
        access_token: 'mfa_access_token',
        id_token: idToken,
        refresh_token: 'mfa_refresh_token',
        token_type: 'Bearer',
        expires_in: 86400,
        scope: 'openid profile email',
      });
    }

    if (grantType === 'http://auth0.com/oauth/grant-type/mfa-oob') {
      return HttpResponse.json({
        access_token: 'mfa_oob_access_token',
        id_token: idToken,
        token_type: 'Bearer',
        expires_in: 86400,
        scope: 'openid profile email',
      });
    }

    if (grantType === 'http://auth0.com/oauth/grant-type/mfa-recovery-code') {
      return HttpResponse.json({
        access_token: 'mfa_recovery_access_token',
        id_token: idToken,
        token_type: 'Bearer',
        expires_in: 86400,
        scope: 'openid profile email',
        recovery_code: 'NEW_RECOVERY_CODE',
      });
    }

    return HttpResponse.json(
      { error: 'unsupported_grant_type', error_description: 'Unsupported grant type' },
      { status: 400 }
    );
  }),
];

const server = setupServer(...restHandlers);

beforeAll(async () => {
  server.listen({ onUnhandledRequest: 'error' });
  idToken = await generateToken(domain, 'user|123', clientId);
});
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

function createServerClient() {
  return new ServerClient({
    domain,
    clientId,
    clientSecret,
    transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
    stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
  });
}

describe('ServerMfaClient', () => {
  describe('mfa property', () => {
    test('should be accessible on ServerClient', () => {
      const client = createServerClient();
      expect(client.mfa).toBeDefined();
    });
  });

  describe('listAuthenticators', () => {
    test('should list authenticators via authClient.mfa', async () => {
      const client = createServerClient();

      const authenticators = await client.mfa.listAuthenticators({ mfaToken });

      expect(authenticators).toHaveLength(2);
      expect(authenticators[0]).toEqual({
        id: 'totp|dev_123',
        authenticatorType: 'otp',
        active: true,
        name: 'Google Authenticator',
        oobChannels: undefined,
        type: undefined,
      });
    });

    test('should throw MfaListAuthenticatorsError on invalid token', async () => {
      const client = createServerClient();

      await expect(client.mfa.listAuthenticators({ mfaToken: 'invalid' })).rejects.toThrow(
        MfaListAuthenticatorsError
      );
    });
  });

  describe('enrollAuthenticator', () => {
    test('should enroll OTP authenticator via authClient.mfa', async () => {
      const client = createServerClient();

      const response = await client.mfa.enrollAuthenticator({
        authenticatorTypes: ['otp'],
        mfaToken,
      });

      expect(response).toHaveProperty('authenticatorType', 'otp');
      expect(response).toHaveProperty('secret');
      expect(response).toHaveProperty('barcodeUri');
    });

    test('should throw MfaEnrollmentError on failure', async () => {
      const client = createServerClient();

      await expect(
        client.mfa.enrollAuthenticator({
          authenticatorTypes: ['recovery-code'] as unknown as ['otp'],
          mfaToken,
        })
      ).rejects.toThrow(MfaEnrollmentError);
    });
  });

  describe('challengeAuthenticator', () => {
    test('should challenge OTP authenticator via authClient.mfa', async () => {
      const client = createServerClient();

      const response = await client.mfa.challengeAuthenticator({
        challengeType: 'otp',
        mfaToken,
      });

      expect(response).toHaveProperty('challengeType', 'otp');
    });

    test('should challenge OOB authenticator via authClient.mfa', async () => {
      const client = createServerClient();

      const response = await client.mfa.challengeAuthenticator({
        challengeType: 'oob',
        mfaToken,
      });

      expect(response).toHaveProperty('challengeType', 'oob');
      expect(response).toHaveProperty('oobCode');
      expect(response).toHaveProperty('bindingMethod');
    });

    test('should include client_secret in challenge request (delegated via authClient.mfa)', async () => {
      let capturedBody: Record<string, string> | undefined;

      server.use(
        http.post(`https://${domain}/mfa/challenge`, async ({ request }) => {
          capturedBody = (await request.json()) as Record<string, string>;
          return HttpResponse.json({ challenge_type: 'otp' });
        })
      );

      const client = createServerClient();
      await client.mfa.challengeAuthenticator({ challengeType: 'otp', mfaToken });

      expect(capturedBody).toBeDefined();
      expect(capturedBody!.client_id).toBe(clientId);
      expect(capturedBody!.client_secret).toBe(clientSecret);
      expect(capturedBody!.mfa_token).toBe(mfaToken);
      expect(capturedBody!.challenge_type).toBe('otp');
    });

    test('should throw MfaChallengeError on failure', async () => {
      server.use(
        http.post(`https://${domain}/mfa/challenge`, () =>
          HttpResponse.json({ error: 'invalid_token', error_description: 'Bad token' }, { status: 401 })
        )
      );
      const client = createServerClient();
      await expect(
        client.mfa.challengeAuthenticator({ challengeType: 'otp', mfaToken: 'bad' })
      ).rejects.toThrow(MfaChallengeError);
    });
  });

  describe('verify', () => {
    test('should verify OTP and return tokens', async () => {
      const client = createServerClient();

      const result = await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      expect(result.accessToken).toBe('mfa_access_token');
      expect(result.idToken).toBe(idToken);
      expect(result.refreshToken).toBe('mfa_refresh_token');
      expect(result.tokenType).toBe('bearer');
      expect(result.expiresAt).toBeGreaterThan(Math.floor(Date.now() / 1000));
      expect(result.scope).toBe('openid profile email');
    });

    test('should verify OOB and return tokens', async () => {
      const client = createServerClient();

      const result = await client.mfa.verify({
        mfaToken,
        factorType: 'oob',
        oobCode: 'oob_code_123',
      });

      expect(result.accessToken).toBe('mfa_oob_access_token');
      expect(result.idToken).toBe(idToken);
      expect(result.tokenType).toBe('bearer');
    });

    test('should verify recovery code and return new recovery code', async () => {
      const client = createServerClient();

      const result = await client.mfa.verify({
        mfaToken,
        factorType: 'recovery-code',
        recoveryCode: 'ABCDEFGH12345678',
      });

      expect(result.accessToken).toBe('mfa_recovery_access_token');
      expect(result.recoveryCode).toBe('NEW_RECOVERY_CODE');
    });

    test('should persist state with updateStateData after OTP verification', async () => {
      const client = createServerClient();

      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      // Verify state was persisted - getSession should return the user data
      const session = await client.getSession();

      expect(session).toBeDefined();
      expect(session!.user).toBeDefined();
      expect(session!.user!.sub).toBe('user|123');
      expect(session!.idToken).toBe(idToken);
      expect(session!.refreshToken).toBe('mfa_refresh_token');
      expect(session!.tokenSets).toHaveLength(1);
      expect(session!.tokenSets[0]!.accessToken).toBe('mfa_access_token');
      expect(session!.tokenSets[0]!.audience).toBe('default');
      expect(session!.tokenSets[0]!.scope).toBe('openid profile email');
    });

    test('should clear the anonymous session after a successful verification', async () => {
      const anonymousStore = new DefaultAnonymousStore({ secret: 'test-secret-that-is-at-least-32-chars' });
      await anonymousStore.set('__a0_anon', {
        sessionToken: '<anon_session_token>',
        createdAt: Math.floor(Date.now() / 1000),
        tokenSets: [],
        domain,
      });
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        anonymousStore,
      });

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      // Verification is where the login completes, so the visitor is no longer anonymous.
      expect(await anonymousStore.get('__a0_anon')).toBeUndefined();
    });

    test('should keep the anonymous session on a failed verification', async () => {
      const anonymousStore = new DefaultAnonymousStore({ secret: 'test-secret-that-is-at-least-32-chars' });
      await anonymousStore.set('__a0_anon', {
        sessionToken: '<anon_session_token>',
        createdAt: Math.floor(Date.now() / 1000),
        tokenSets: [],
        domain,
      });
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        anonymousStore,
      });

      await expect(client.mfa.verify({ mfaToken, factorType: 'otp', otp: '000000' })).rejects.toThrow();

      expect((await anonymousStore.get('__a0_anon'))?.sessionToken).toBe('<anon_session_token>');
    });

    test('should persist state with custom audience', async () => {
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        authorizationParams: {
          audience: 'https://api.example.com',
        },
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      const session = await client.getSession();
      expect(session!.tokenSets[0]!.audience).toBe('https://api.example.com');
    });

    test('should allow overriding audience in verify options', async () => {
      const client = createServerClient();

      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
        audience: 'https://custom-api.example.com',
      });

      const session = await client.getSession();
      expect(session!.tokenSets[0]!.audience).toBe('https://custom-api.example.com');
    });

    test('should update existing state (step-up MFA scenario)', async () => {
      const client = createServerClient();

      // First verify to establish initial state
      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      // Second verify with different audience (step-up)
      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
        audience: 'https://step-up-api.example.com',
      });

      const session = await client.getSession();
      expect(session!.tokenSets).toHaveLength(2);
      expect(session!.tokenSets.find((ts) => ts.audience === 'default')).toBeDefined();
      expect(session!.tokenSets.find((ts) => ts.audience === 'https://step-up-api.example.com')).toBeDefined();
    });

    test('should save the requested scope with the token, and replace it on a later verification for the same scope', async () => {
      const client = createServerClient();
      const scope = 'openid profile email offline_access read:orders';

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope });
      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope });

      const session = await client.getSession();
      expect(session!.tokenSets).toHaveLength(1);
      expect(session!.tokenSets[0]).toMatchObject({ scope: 'openid profile email', requestedScope: scope });
    });

    test('should merge the requested scope with the configured scope, as getAccessToken does', async () => {
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        authorizationParams: { scope: 'openid profile email offline_access' },
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope: 'read:orders' });

      const session = await client.getSession();
      expect(session!.tokenSets[0]!.requestedScope).toBe('openid profile email offline_access read:orders');
    });

    test('should not send the requested scope to Auth0', async () => {
      let capturedBody: FormData | undefined;
      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({
            access_token: 'mfa-access-token',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );
      const client = createServerClient();

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope: 'openid read:orders' });

      expect(capturedBody!.get('scope')).toBeNull();
    });

    describe('mergeScopes: false, as the getAccessToken() call that raised mfa_required used', () => {
      const configured = () =>
        new ServerClient({
          domain,
          clientId,
          clientSecret,
          authorizationParams: { scope: 'openid profile email offline_access' },
          transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
          stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        });

      test('saves the token for the scope alone, not also for the configured scope', async () => {
        const client = configured();

        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope: 'transfer:funds', mergeScopes: false });

        const session = await client.getSession();
        expect(session!.tokenSets[0]!.requestedScope).toBe('transfer:funds');
      });

      test('mergeScopes: true or omitted still merges with the configured scope', async () => {
        for (const mergeScopes of [true, undefined]) {
          const client = configured();

          await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope: 'transfer:funds', mergeScopes });

          const session = await client.getSession();
          expect(session!.tokenSets[0]!.requestedScope).toBe('openid profile email offline_access transfer:funds');
        }
      });

      test('does not send mergeScopes or the scope to Auth0', async () => {
        let capturedBody: FormData | undefined;
        server.use(
          http.post(`https://${domain}/custom/token`, async ({ request }) => {
            capturedBody = await request.formData();
            return HttpResponse.json({
              access_token: 'mfa-access-token',
              id_token: idToken,
              token_type: 'Bearer',
              expires_in: 86400,
              scope: 'transfer:funds',
            });
          })
        );
        const client = createServerClient();

        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', scope: 'transfer:funds', mergeScopes: false });

        expect(capturedBody!.get('scope')).toBeNull();
        expect(capturedBody!.get('mergeScopes')).toBeNull();
        expect(capturedBody!.get('merge_scopes')).toBeNull();
      });
    });

    test('should include client_secret in token request', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({
            access_token: 'test_access_token',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      const client = createServerClient();

      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      expect(capturedBody).toBeDefined();
      expect(capturedBody!.get('client_id')).toBe(clientId);
      expect(capturedBody!.get('client_secret')).toBe(clientSecret);
      expect(capturedBody!.get('mfa_token')).toBe(mfaToken);
      expect(capturedBody!.get('grant_type')).toBe('http://auth0.com/oauth/grant-type/mfa-otp');
      expect(capturedBody!.get('otp')).toBe('123456');
    });

    test('should include oob_code and binding_code for OOB verification', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({
            access_token: 'test_access_token',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
          });
        })
      );

      const client = createServerClient();

      await client.mfa.verify({
        mfaToken,
        factorType: 'oob',
        oobCode: 'oob_code_123',
        bindingCode: 'binding_456',
      });

      expect(capturedBody!.get('oob_code')).toBe('oob_code_123');
      expect(capturedBody!.get('binding_code')).toBe('binding_456');
    });

    test('should include recovery_code for recovery verification', async () => {
      let capturedBody: FormData | undefined;

      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedBody = await request.formData();
          return HttpResponse.json({
            access_token: 'test_access_token',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
            recovery_code: 'NEW_CODE',
          });
        })
      );

      const client = createServerClient();

      await client.mfa.verify({
        mfaToken,
        factorType: 'recovery-code',
        recoveryCode: 'OLD_CODE',
      });

      expect(capturedBody!.get('recovery_code')).toBe('OLD_CODE');
    });

    test('should throw MfaVerifyError on invalid MFA token', async () => {
      const client = createServerClient();

      await expect(
        client.mfa.verify({
          mfaToken: 'invalid-token',
          factorType: 'otp',
          otp: '123456',
        })
      ).rejects.toThrow(MfaVerifyError);
    });

    test('should throw MfaVerifyError on invalid OTP code', async () => {
      const client = createServerClient();

      await expect(
        client.mfa.verify({
          mfaToken,
          factorType: 'otp',
          otp: 'wrong-code',
        })
      ).rejects.toThrow(MfaVerifyError);
    });

    test('should throw MfaVerifyError with error details', async () => {
      const client = createServerClient();

      try {
        await client.mfa.verify({
          mfaToken: 'invalid-token',
          factorType: 'otp',
          otp: '123456',
        });
        expect.fail('Should have thrown');
      } catch (error) {
        expect(error).toBeInstanceOf(MfaVerifyError);
        const mfaError = error as MfaVerifyError;
        expect(mfaError.code).toBe('mfa_verify_error');
        expect(mfaError.cause).toBeDefined();
        expect(mfaError.cause!.error).toBe('invalid_grant');
        expect(mfaError.cause!.error_description).toBe('Malformed mfa_token');
      }
    });

    test('static mode merges a response without an ID token into a session stored under another domain', async () => {
      const stateStore = new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' });
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore,
      });
      // A session written while the app was on another (canonical) domain. Static mode has one
      // tenant, so it must still be merged, and re-stamped with the configured domain.
      await stateStore.set('__a0_session', {
        domain: 'old.example.com',
        user: { sub: 'user|123' },
        idToken,
        refreshToken: 'stored_refresh_token',
        tokenSets: [
          { audience: 'default', scope: 'openid', accessToken: 'stored_access_token', expiresAt: 9999999999 },
        ],
        internal: { sid: 'sid', createdAt: Math.floor(Date.now() / 1000) },
      });
      server.use(
        http.post(`https://${domain}/custom/token`, () =>
          HttpResponse.json({ access_token: 'access_only', token_type: 'Bearer', expires_in: 86400, scope: 'read:x' })
        )
      );

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      const stored = await stateStore.get('__a0_session');
      expect(stored!.user!.sub).toBe('user|123');
      expect(stored!.refreshToken).toBe('stored_refresh_token');
      expect(stored!.tokenSets.map((t) => t.accessToken)).toEqual(['stored_access_token', 'access_only']);
      expect(stored!.domain).toBe(domain);
    });

    test('should handle verify response without id_token', async () => {
      server.use(
        http.post(`https://${domain}/custom/token`, async () => {
          return HttpResponse.json({
            access_token: 'access_only',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid',
          });
        })
      );

      const client = createServerClient();

      const result = await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      expect(result.accessToken).toBe('access_only');
      expect(result.idToken).toBeUndefined();
      expect(result.refreshToken).toBeUndefined();
    });

    test('should throw MfaVerifyError when id_token is a malformed JWT', async () => {
      server.use(
        http.post(`https://${domain}/custom/token`, async () => {
          return HttpResponse.json({
            access_token: 'some_access_token',
            id_token: 'this.is.not.a.valid.jwt',
            token_type: 'Bearer',
            expires_in: 86400,
          });
        })
      );

      const client = createServerClient();

      await expect(
        client.mfa.verify({
          mfaToken,
          factorType: 'otp',
          otp: '123456',
        })
      ).rejects.toThrow(MfaVerifyError);
    });

    test('should throw MfaVerifyError when server returns a non-JSON error response', async () => {
      server.use(
        http.post(`https://${domain}/custom/token`, () => {
          return new HttpResponse('<html>Bad Gateway</html>', {
            status: 502,
            headers: { 'Content-Type': 'text/html' },
          });
        })
      );

      const client = createServerClient();

      await expect(
        client.mfa.verify({
          mfaToken,
          factorType: 'otp',
          otp: '123456',
        })
      ).rejects.toThrow(MfaVerifyError);
    });

    test('should wipe existing session when id_token sub differs from existing state', async () => {
      const differentUserToken = await generateToken(domain, 'user|different', clientId);

      const client = createServerClient();

      // Establish initial session for user|123 using the default handler
      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      const initialSession = await client.getSession();
      expect(initialSession!.user!.sub).toBe('user|123');

      // Override handler to return a different user's id_token
      server.use(
        http.post(`https://${domain}/custom/token`, async () => {
          return HttpResponse.json({
            access_token: 'new_access_token',
            id_token: differentUserToken,
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      // Verify as a different user — updateStateData should wipe and replace the session
      await client.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      const newSession = await client.getSession();
      expect(newSession!.user!.sub).toBe('user|different');
      expect(newSession!.tokenSets).toHaveLength(1);
    });

    test('stamps sessionExpiresAt from the id_token session_expiry claim on the persisted session', async () => {
      const iat = Math.floor(Date.now() / 1000);
      const sessionExpiry = iat + 3600;
      const tokenWithCeiling = await generateToken(domain, 'user|123', clientId, undefined, {
        session_expiry: sessionExpiry,
      });

      server.use(
        http.post(`https://${domain}/custom/token`, async () => {
          return HttpResponse.json({
            access_token: 'mfa_access_token',
            id_token: tokenWithCeiling,
            refresh_token: 'mfa_refresh_token',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      const client = createServerClient();

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      const session = await client.getSession();
      expect(session!.sessionExpiresAt).toBe(sessionExpiry);
    });

    test('throws SessionExpiredError and persists nothing when the id_token session_expiry is already past', async () => {
      const iat = Math.floor(Date.now() / 1000);
      // session_expiry at iat → born expired (lockout guard at the MFA login site).
      const bornExpiredToken = await generateToken(domain, 'user|123', clientId, undefined, {
        iat,
        session_expiry: iat,
      });

      server.use(
        http.post(`https://${domain}/custom/token`, async () => {
          return HttpResponse.json({
            access_token: 'mfa_access_token',
            id_token: bornExpiredToken,
            refresh_token: 'mfa_refresh_token',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      const client = createServerClient();

      await expect(client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' })).rejects.toBeInstanceOf(
        SessionExpiredError
      );

      // The born-expired session must not have been persisted.
      const session = await client.getSession();
      expect(session).toBeUndefined();
    });
  });

  describe('isMfaRequiredError', () => {
    test('is true and mfa_token is accessible when the token endpoint returns mfa_required', async () => {
      // The OIDC discovery mock sets token_endpoint to /custom/token.
      // getAccessToken delegates to authClient.getTokenByRefreshToken, which hits that endpoint.
      server.use(
        http.post(`https://${domain}/custom/token`, () =>
          HttpResponse.json({ error: 'mfa_required', mfa_token: 'step_up_mfa_token' }, { status: 403 })
        )
      );

      const client = createServerClient();

      try {
        await client.authClient.getTokenByRefreshToken({ refreshToken: 'any_refresh_token' });
        expect.fail('should have thrown');
      } catch (err) {
        expect(isMfaRequiredError(err)).toBe(true);
        if (isMfaRequiredError(err)) {
          expect(err.cause.mfa_token).toBe('step_up_mfa_token');
        }
      }
    });
  });

  describe('mfa in resolver mode', () => {
    const makeResolverClient = (resolver: (storeOptions?: unknown) => Promise<string>) =>
      new ServerClient({
        domain: resolver,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

    test('mfa getter no longer throws when domain is a resolver function', () => {
      const resolverClient = makeResolverClient(async () => domain);

      expect(() => resolverClient.mfa).not.toThrow();
      expect(resolverClient.mfa).toBeDefined();
    });

    test('listAuthenticators resolves the domain per call with storeOptions', async () => {
      const resolver = vi.fn(async () => domain);
      const client = makeResolverClient(resolver);
      const storeOptions = { req: 'list-req' };

      const authenticators = await client.mfa.listAuthenticators({ mfaToken }, undefined, storeOptions);

      expect(authenticators).toHaveLength(2);
      expect(resolver).toHaveBeenCalledWith(storeOptions);
    });

    test('enrollAuthenticator resolves the domain per call with storeOptions', async () => {
      const resolver = vi.fn(async () => domain);
      const client = makeResolverClient(resolver);
      const storeOptions = { req: 'enroll-req' };

      const response = await client.mfa.enrollAuthenticator(
        { authenticatorTypes: ['otp'], mfaToken },
        undefined,
        storeOptions
      );

      expect(response).toHaveProperty('authenticatorType', 'otp');
      expect(resolver).toHaveBeenCalledWith(storeOptions);
    });

    test('challengeAuthenticator resolves the domain per call with storeOptions', async () => {
      const resolver = vi.fn(async () => domain);
      const client = makeResolverClient(resolver);
      const storeOptions = { req: 'challenge-req' };

      const response = await client.mfa.challengeAuthenticator(
        { challengeType: 'otp', mfaToken },
        undefined,
        storeOptions
      );

      expect(response).toHaveProperty('challengeType', 'otp');
      expect(resolver).toHaveBeenCalledWith(storeOptions);
    });

    test('verify resolves the domain per call and persists state stamped with the resolved domain', async () => {
      const resolver = vi.fn(async () => domain);
      const client = makeResolverClient(resolver);
      const storeOptions = { req: 'verify-req' };

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, storeOptions);

      expect(resolver).toHaveBeenCalledWith(storeOptions);

      // getSession in resolver mode validates the stamped domain against the resolved current
      // domain; returning a valid session proves the resolved string (not the resolver function)
      // was stamped into state.
      const session = await client.getSession(storeOptions);
      expect(session).toBeDefined();
      expect(session!.user!.sub).toBe('user|123');
      expect(session!.domain).toBe(domain);
    });

    describe('with two tenants', () => {
      const otherDomain = 'other.auth0.local';
      const byTenant = async (storeOptions?: unknown) =>
        (storeOptions as { tenant?: string } | undefined)?.tenant === 'other' ? otherDomain : domain;

      // A second tenant with its own discovery document, keys, authenticators and token endpoint, so a
      // request that reaches the wrong tenant returns different data (or fails) instead of passing.
      const useOtherTenant = async () => {
        const otherIdToken = await generateToken(otherDomain, 'user|other', clientId);
        server.use(
          http.get(`https://${otherDomain}/.well-known/openid-configuration`, () =>
            HttpResponse.json(buildOpenIdConfiguration(otherDomain))
          ),
          http.get(`https://${otherDomain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks })),
          http.get(`https://${otherDomain}/mfa/authenticators`, ({ request }) =>
            request.headers.get('Authorization') === `Bearer ${mfaToken}`
              ? HttpResponse.json([
                  { id: 'totp|other', authenticator_type: 'otp', active: true, name: 'Other tenant authenticator' },
                ])
              : HttpResponse.json({ error: 'invalid_token' }, { status: 401 })
          ),
          http.post(`https://${otherDomain}/custom/token`, () =>
            HttpResponse.json({
              access_token: 'other_access_token',
              id_token: otherIdToken,
              refresh_token: 'other_refresh_token',
              token_type: 'Bearer',
              expires_in: 86400,
              scope: 'openid profile email',
            })
          )
        );
      };

      test('listAuthenticators reaches the tenant that storeOptions resolves to', async () => {
        await useOtherTenant();
        const client = makeResolverClient(byTenant);

        const fromOther = await client.mfa.listAuthenticators({ mfaToken }, undefined, { tenant: 'other' });
        const fromDefault = await client.mfa.listAuthenticators({ mfaToken }, undefined, { tenant: 'default' });

        expect(fromOther.map((a) => a.id)).toEqual(['totp|other']);
        expect(fromDefault).toHaveLength(2);
      });

      test('verify exchanges at the resolved tenant and stamps that tenant on the session', async () => {
        await useOtherTenant();
        const client = makeResolverClient(byTenant);
        const storeOptions = { tenant: 'other' };

        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, storeOptions);

        const session = await client.getSession(storeOptions);
        expect(session).toBeDefined();
        expect(session!.domain).toBe(otherDomain);
        expect(session!.user!.sub).toBe('user|other');
        expect(session!.tokenSets[0]!.accessToken).toBe('other_access_token');
      });

      // A response without an ID token gives `updateStateData` no `iss`/`sub` to compare.
      const respondWithoutIdToken = (tenantDomain: string, accessToken: string) =>
        server.use(
          http.post(`https://${tenantDomain}/custom/token`, () =>
            HttpResponse.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 86400, scope: 'read:x' })
          )
        );

      test("verify without an ID token does not carry another tenant's session into this tenant", async () => {
        await useOtherTenant();
        const stateStore = new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' });
        const client = new ServerClient({
          domain: byTenant,
          clientId,
          clientSecret,
          transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
          stateStore,
        });

        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { tenant: 'default' });
        expect((await stateStore.get('__a0_session'))!.user!.sub).toBe('user|123');

        respondWithoutIdToken(otherDomain, 'other_access_only');
        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { tenant: 'other' });

        const stored = await stateStore.get('__a0_session');
        expect(stored!.domain).toBe(otherDomain);
        expect(stored!.user).toBeUndefined();
        expect(stored!.idToken).toBeUndefined();
        expect(stored!.refreshToken).toBeUndefined();
        expect(stored!.tokenSets.map((t) => t.accessToken)).toEqual(['other_access_only']);
        // The default tenant no longer sees a session either: the record now belongs to the other tenant.
        expect(await client.getSession({ tenant: 'default' })).toBeUndefined();
      });

      test('verify without an ID token still merges into the same tenant session (step-up)', async () => {
        await useOtherTenant();
        const stateStore = new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' });
        const client = new ServerClient({
          domain: byTenant,
          clientId,
          clientSecret,
          transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
          stateStore,
        });

        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { tenant: 'other' });

        respondWithoutIdToken(otherDomain, 'step_up_access_token');
        await client.mfa.verify(
          { mfaToken, factorType: 'otp', otp: '123456', audience: 'https://api.example.com' },
          { tenant: 'other' }
        );

        const stored = await stateStore.get('__a0_session');
        expect(stored!.domain).toBe(otherDomain);
        expect(stored!.user!.sub).toBe('user|other');
        expect(stored!.refreshToken).toBe('other_refresh_token');
        expect(stored!.tokenSets.map((t) => t.accessToken)).toEqual(['other_access_token', 'step_up_access_token']);
      });

      test('a failing resolver surfaces its error and no request is made', async () => {
        const client = makeResolverClient(async () => {
          throw new Error('no tenant for this request');
        });

        await expect(client.mfa.listAuthenticators({ mfaToken }, undefined, { tenant: 'x' })).rejects.toThrow(
          'no tenant for this request'
        );
        await expect(
          client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { tenant: 'x' })
        ).rejects.toThrow('no tenant for this request');
      });
    });

    test('verify clears the anonymous session in resolver mode too', async () => {
      const anonymousStore = new DefaultAnonymousStore({ secret: 'test-secret-that-is-at-least-32-chars' });
      await anonymousStore.set('__a0_anon', {
        sessionToken: '<anon_session_token>',
        createdAt: Math.floor(Date.now() / 1000),
        tokenSets: [],
        domain,
      });
      const client = new ServerClient({
        domain: async () => domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        anonymousStore,
      });

      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' }, { req: 'verify-req' });

      expect(await anonymousStore.get('__a0_anon')).toBeUndefined();
    });
  });

  // ==============================================================================
  // PHASE 10: Per-Request Options Tests for MFA
  // ==============================================================================

  describe('requestOptions parameter forwarding', () => {
    // Test B1: listAuthenticators — requestOptions forwarded
    test('listAuthenticators - should forward requestOptions to authClient.mfa.listAuthenticators', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
      const spy = vi.spyOn(serverClient.authClient.mfa, 'listAuthenticators');

      await serverClient.mfa.listAuthenticators({ mfaToken }, mockRequestOptions);

      expect(spy).toHaveBeenCalledWith(
        expect.any(Object),
        mockRequestOptions
      );

      spy.mockRestore();
    });

    test('listAuthenticators - should work without requestOptions', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const result = await serverClient.mfa.listAuthenticators({ mfaToken });

      expect(result).toBeDefined();
    });

    // Test B2: enrollAuthenticator — requestOptions forwarded
    test('enrollAuthenticator - should forward requestOptions to authClient.mfa.enrollAuthenticator', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const mockRequestOptions = { signal: new AbortController().signal };
      const spy = vi.spyOn(serverClient.authClient.mfa, 'enrollAuthenticator');

      await serverClient.mfa.enrollAuthenticator(
        { mfaToken, authenticatorTypes: ['otp'] },
        mockRequestOptions
      );

      expect(spy).toHaveBeenCalledWith(
        expect.any(Object),
        mockRequestOptions
      );

      spy.mockRestore();
    });

    test('enrollAuthenticator - should work without requestOptions', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const result = await serverClient.mfa.enrollAuthenticator({
        mfaToken,
        authenticatorTypes: ['otp'],
      });

      expect(result).toBeDefined();
    });

    // Test B3: challengeAuthenticator — requestOptions forwarded
    test('challengeAuthenticator - should forward requestOptions to authClient.mfa.challengeAuthenticator', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const mockRequestOptions = { headers: { 'X-Custom': 'value' } };
      const spy = vi.spyOn(serverClient.authClient.mfa, 'challengeAuthenticator');

      await serverClient.mfa.challengeAuthenticator(
        { mfaToken, challengeType: 'otp' },
        mockRequestOptions
      );

      expect(spy).toHaveBeenCalledWith(
        expect.any(Object),
        mockRequestOptions
      );

      spy.mockRestore();
    });

    test('challengeAuthenticator - should work without requestOptions', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const result = await serverClient.mfa.challengeAuthenticator({
        mfaToken,
        challengeType: 'otp',
      });

      expect(result).toBeDefined();
    });

    // Test B4: verify — requestOptions forwarded (double trailing: storeOptions, requestOptions)
    test('verify - should forward requestOptions to authClient.mfa.verify', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const mockRequestOptions = { signal: new AbortController().signal };
      const spy = vi.spyOn(serverClient.authClient.mfa, 'verify');

      await serverClient.mfa.verify(
        { mfaToken, factorType: 'otp', otp: '123456' },
        undefined,
        mockRequestOptions
      );

      expect(spy).toHaveBeenCalledWith(
        expect.any(Object),
        mockRequestOptions
      );

      spy.mockRestore();
    });

    test('verify - should work without requestOptions', async () => {
      const serverClient = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
        stateStore: new DefaultStateStore({ secret: 'test-secret-that-is-at-least-32-chars' }),
      });

      const result = await serverClient.mfa.verify({
        mfaToken,
        factorType: 'otp',
        otp: '123456',
      });

      expect(result).toBeDefined();
    });
  });

  // ==============================================================================
  // PHASE 11: MSW-based requestOptions header forwarding tests
  // ==============================================================================

  describe('requestOptions header forwarding (MSW)', () => {
    // These tests wire an MSW handler that captures the x-request-tag header,
    // then assert the header reaches the outbound HTTP request. A spy-based
    // test cannot verify this; only MSW probes the actual fetch layer.

    test('listAuthenticators forwards per-request headers to the outbound GET /mfa/authenticators', async () => {
      let capturedTag: string | null = null;

      server.use(
        http.get(`https://${domain}/mfa/authenticators`, ({ request }) => {
          capturedTag = request.headers.get('x-request-tag');
          return HttpResponse.json(mockAuthenticators);
        })
      );

      const client = createServerClient();
      await client.mfa.listAuthenticators(
        { mfaToken },
        { headers: { 'x-request-tag': 'mfa-list-test' } }
      );

      expect(capturedTag).toBe('mfa-list-test');
    });

    test('listAuthenticators sends no per-request header when requestOptions is omitted', async () => {
      let capturedTag: string | null | undefined = undefined;

      server.use(
        http.get(`https://${domain}/mfa/authenticators`, ({ request }) => {
          capturedTag = request.headers.get('x-request-tag');
          return HttpResponse.json(mockAuthenticators);
        })
      );

      const client = createServerClient();
      await client.mfa.listAuthenticators({ mfaToken });

      expect(capturedTag).toBeNull();
    });

    test('verify forwards per-request headers to the outbound POST token request', async () => {
      let capturedTag: string | null = null;

      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedTag = request.headers.get('x-request-tag');
          return HttpResponse.json({
            access_token: 'mfa_access_token',
            id_token: idToken,
            refresh_token: 'mfa_refresh_token',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      const client = createServerClient();
      await client.mfa.verify(
        { mfaToken, factorType: 'otp', otp: '123456' },
        undefined,
        { headers: { 'x-request-tag': 'mfa-verify-test' } }
      );

      expect(capturedTag).toBe('mfa-verify-test');
    });

    test('verify sends no per-request header when requestOptions is omitted', async () => {
      let capturedTag: string | null | undefined = undefined;

      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          capturedTag = request.headers.get('x-request-tag');
          return HttpResponse.json({
            access_token: 'mfa_access_token',
            id_token: idToken,
            refresh_token: 'mfa_refresh_token',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      const client = createServerClient();
      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456' });

      expect(capturedTag).toBeNull();
    });
  });
  describe('verify: what it saves for `origin`', () => {
    const secret = 'test-secret-that-is-at-least-32-chars';
    const now = () => Math.floor(Date.now() / 1000);

    // A session of `user|123` for audience A, as an earlier login left it.
    const existingSession = (): StateData => ({
      user: { sub: 'user|123', iss: `https://${domain}/`, name: 'Before', org_id: 'org_a' },
      idToken: 'old-id-token',
      refreshToken: 'old-refresh-token',
      tokenSets: [{ audience: 'https://api-a', accessToken: 'at-a', scope: 'openid profile email', expiresAt: now() + 3600 }],
      internal: { sid: 'old-sid', createdAt: 1 },
    });

    const setup = async (state: StateData, idTokenClaims: Record<string, unknown> = {}) => {
      const stateStore = new DefaultStateStore({ secret });
      await stateStore.set('__a0_session', state);
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        transactionStore: new DefaultTransactionStore({ secret }),
        stateStore,
      });
      const loginIdToken = await generateToken(domain, 'user|123', clientId, undefined, {
        sid: 'new-sid',
        name: 'After',
        org_id: 'org_a',
        ...idTokenClaims,
      });
      server.use(
        http.post(`https://${domain}/custom/token`, () =>
          HttpResponse.json({
            access_token: 'at-b',
            id_token: loginIdToken,
            refresh_token: 'rt-of-the-new-family',
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          })
        )
      );
      return { client, stateStore };
    };

    const verify = (client: ServerClient, options: { audience?: string; origin?: 'login' | 'refresh' }) =>
      client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', audience: 'https://api-b', ...options });

    test('origin "login" completes a login: its token set goes first and the identity comes from its ID token', async () => {
      const { client, stateStore } = await setup(existingSession());

      await verify(client, { origin: 'login' });

      const state = (await stateStore.get('__a0_session'))!;
      expect(state.tokenSets.map((set) => set.audience)).toEqual(['https://api-b', 'https://api-a']);
      expect(state.user?.name).toBe('After');
      expect(state.internal.sid).toBe('new-sid');
      expect(state.internal.createdAt).toBeGreaterThan(1);
    });

    test('origin "login" followed by a bare getAccessToken() refreshes the new family under the audience it belongs to', async () => {
      const { client, stateStore } = await setup(existingSession());
      await verify(client, { origin: 'login' });
      const state = (await stateStore.get('__a0_session'))!;
      await stateStore.set('__a0_session', {
        ...state,
        tokenSets: state.tokenSets.map((set) => ({ ...set, expiresAt: now() - 10 })),
      });
      let sentRefreshToken: string | null = null;
      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          sentRefreshToken = (await request.formData()).get('refresh_token') as string;
          return HttpResponse.json({
            access_token: 'refreshed-for-b',
            token_type: 'Bearer',
            expires_in: 3600,
            scope: 'openid profile email',
          });
        })
      );

      await client.getAccessToken();

      // The refresh token of the new family is for B, so the token it returns belongs under B.
      expect(sentRefreshToken).toBe('rt-of-the-new-family');
      const after = (await stateStore.get('__a0_session'))!;
      expect(after.tokenSets.find((set) => set.accessToken === 'refreshed-for-b')?.audience).toBe('https://api-b');
      expect(after.tokenSets.find((set) => set.audience === 'https://api-a')?.accessToken).toBe('at-a');
    });

    test('origin "login" for another organization starts a fresh session', async () => {
      const { client, stateStore } = await setup(existingSession(), { org_id: 'org_b' });

      await verify(client, { origin: 'login' });

      const state = (await stateStore.get('__a0_session'))!;
      expect(state.tokenSets.map((set) => set.audience)).toEqual(['https://api-b']);
      expect(state.user?.org_id).toBe('org_b');
    });

    test('origin "refresh" is a step-up: the session keeps its identity and the token set is added after the others', async () => {
      const { client, stateStore } = await setup(existingSession());

      await verify(client, { origin: 'refresh' });

      const state = (await stateStore.get('__a0_session'))!;
      expect(state.tokenSets.map((set) => set.audience)).toEqual(['https://api-a', 'https://api-b']);
      expect(state.user?.name).toBe('Before');
      expect(state.internal).toEqual({ sid: 'old-sid', createdAt: 1 });
    });

    test('without origin, verify behaves as "refresh"', async () => {
      const { client, stateStore } = await setup(existingSession());

      await verify(client, {});

      const state = (await stateStore.get('__a0_session'))!;
      expect(state.tokenSets.map((set) => set.audience)).toEqual(['https://api-a', 'https://api-b']);
      expect(state.user?.name).toBe('Before');
      expect(state.internal.sid).toBe('old-sid');
    });

    test('origin is not sent to Auth0', async () => {
      const { client } = await setup(existingSession());
      let body: URLSearchParams | undefined;
      server.use(
        http.post(`https://${domain}/custom/token`, async ({ request }) => {
          body = new URLSearchParams(await request.text());
          return HttpResponse.json({
            access_token: 'at-b',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 86400,
            scope: 'openid profile email',
          });
        })
      );

      await verify(client, { origin: 'login' });

      expect(body?.has('origin')).toBe(false);
    });
  });
  describe('verify with origin "login": the audience label is the one the logins store', () => {
    const secret = 'test-secret-that-is-at-least-32-chars';

    const labels = async (clientAudience: string | undefined, callOptions: Record<string, unknown>) => {
      const stateStore = new DefaultStateStore({ secret });
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        ...(clientAudience !== undefined && { authorizationParams: { audience: clientAudience } }),
        transactionStore: new DefaultTransactionStore({ secret }),
        stateStore,
      });
      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', origin: 'login', ...callOptions });
      return (await stateStore.get('__a0_session'))!.tokenSets.map((set) => set.audience);
    };

    test('a call with an explicit audience stores under it', async () => {
      expect(await labels('https://api-a', { audience: 'https://api-b' })).toEqual(['https://api-b']);
    });

    test('a call without an audience stores under the audience of the client', async () => {
      expect(await labels('https://api-a', {})).toEqual(['https://api-a']);
    });

    test("a call with audience '' means no audience, not the audience of the client, and stores under default", async () => {
      expect(await labels('https://api-a', { audience: '' })).toEqual(['default']);
    });

    test('a call with audience: undefined means no audience too', async () => {
      expect(await labels('https://api-a', { audience: undefined })).toEqual(['default']);
    });

    test("a client configured with audience '' stores under default", async () => {
      expect(await labels('', {})).toEqual(['default']);
    });

    test('a client without an audience stores under default', async () => {
      expect(await labels(undefined, {})).toEqual(['default']);
    });
  });
  describe('verify with origin "refresh": the label follows the refresh, as in getAccessToken()', () => {
    const secret = 'test-secret-that-is-at-least-32-chars';
    const now = () => Math.floor(Date.now() / 1000);

    // The client is configured for A, and the latest login was for B.
    const run = async (callOptions: Record<string, unknown>, tokenSets = [
      { audience: 'https://api-b', accessToken: 'at-b', scope: 'openid profile email', expiresAt: now() + 3600 },
      { audience: 'https://api-a', accessToken: 'at-a', scope: 'openid profile email', expiresAt: now() + 3600 },
    ]) => {
      const stateStore = new DefaultStateStore({ secret });
      await stateStore.set('__a0_session', {
        user: { sub: 'user|123', iss: `https://${domain}/` },
        idToken: 'old',
        refreshToken: 'rt-of-the-b-login',
        tokenSets,
        internal: { sid: 'old-sid', createdAt: 1 },
      } as StateData);
      const client = new ServerClient({
        domain,
        clientId,
        clientSecret,
        authorizationParams: { audience: 'https://api-a' },
        transactionStore: new DefaultTransactionStore({ secret }),
        stateStore,
      });
      await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', origin: 'refresh', ...callOptions });
      const state = (await stateStore.get('__a0_session'))!;
      return state.tokenSets.map((set) => `${set.audience}:${set.accessToken}`);
    };

    test('a step-up of a bare getAccessToken() is stored under the latest login, which is what was refreshed', async () => {
      expect(await run({})).toEqual(['https://api-b:mfa_access_token', 'https://api-a:at-a']);
    });

    test('an explicit audience still wins', async () => {
      expect(await run({ audience: 'https://api-a' })).toEqual(['https://api-b:at-b', 'https://api-a:mfa_access_token']);
    });

    test("audience '' means no audience: the latest login too", async () => {
      expect(await run({ audience: '' })).toEqual(['https://api-b:mfa_access_token', 'https://api-a:at-a']);
    });

    test('a session without token sets falls back to the audience of the client', async () => {
      expect(await run({}, [])).toEqual(['https://api-a:mfa_access_token']);
    });

    test('origin "login" keeps the login rule: the audience of the client', async () => {
      expect(await run({ origin: 'login' })).toEqual(['https://api-a:mfa_access_token', 'https://api-b:at-b']);
    });

    describe('the audience recorded for the refresh token', () => {
      // The latest login was for B and returned no refresh token, so the session holds the refresh token of the A login.
      const runWithRecord = async (internal: Record<string, unknown>, callOptions: Record<string, unknown>) => {
        const stateStore = new DefaultStateStore({ secret });
        await stateStore.set('__a0_session', {
          user: { sub: 'user|123', iss: `https://${domain}/` },
          idToken: 'old',
          refreshToken: 'rt-of-the-a-login',
          tokenSets: [
            { audience: 'https://api-b', accessToken: 'at-b', scope: 'openid profile email', expiresAt: now() + 3600 },
            { audience: 'https://api-a', accessToken: 'at-a', scope: 'openid profile email', expiresAt: now() + 3600 },
          ],
          internal: { sid: 'old-sid', createdAt: 1, ...internal },
        } as StateData);
        const client = new ServerClient({
          domain,
          clientId,
          clientSecret,
          authorizationParams: { audience: 'https://api-a' },
          transactionStore: new DefaultTransactionStore({ secret }),
          stateStore,
        });
        await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', ...callOptions } as never);
        return (await stateStore.get('__a0_session'))!;
      };
      const recordForA = {
        refreshTokenAudience: 'https://api-a',
        refreshTokenFingerprint: fingerprintRefreshToken('rt-of-the-a-login'),
      };

      test('a step-up refresh keeps the recorded audience with the new refresh token', async () => {
        const state = await runWithRecord(recordForA, { origin: 'refresh', audience: 'https://api-a' });

        expect(state.refreshToken).toBe('mfa_refresh_token');
        expect(getRefreshTokenAudience(state)).toBe('https://api-a');
      });

      test('a step-up refresh of a session that has no record does not record a guess', async () => {
        const state = await runWithRecord({}, { origin: 'refresh', audience: 'https://api-a' });

        expect(state.refreshToken).toBe('mfa_refresh_token');
        expect(state.internal.refreshTokenAudience).toBeUndefined();
      });

      test('a login records the audience it is stored under', async () => {
        const state = await runWithRecord(recordForA, { origin: 'login', audience: 'https://api-b' });

        expect(state.refreshToken).toBe('mfa_refresh_token');
        expect(getRefreshTokenAudience(state)).toBe('https://api-b');
      });
    });
  });
});

describe('ServerMfaClient.verify - the session_expiry ceiling', () => {
  const secret = 'test-secret-that-is-at-least-32-chars';
  const now = () => Math.floor(Date.now() / 1000);
  const ceilingAtLogin = now() + 3600;

  /** Answers the MFA verify with an ID token for `sub`, carrying `session_expiry` when given. */
  const answerWith = async (sub: string, sessionExpiry?: number) => {
    const idToken = await generateToken(
      domain,
      sub,
      clientId,
      undefined,
      sessionExpiry === undefined ? undefined : { session_expiry: sessionExpiry }
    );
    server.use(
      http.post(`https://${domain}/custom/token`, () =>
        HttpResponse.json({
          access_token: 'mfa_access_token',
          id_token: idToken,
          refresh_token: 'mfa_refresh_token',
          token_type: 'Bearer',
          expires_in: 86400,
          scope: 'openid profile email',
        })
      )
    );
  };

  /** A session of user|123 whose login set the ceiling, then an MFA verify with `options`. */
  const verifyOn = async (options: Record<string, unknown>, withSession = true) => {
    const stateStore = new DefaultStateStore({ secret });
    if (withSession) {
      await stateStore.set('__a0_session', {
        user: { sub: 'user|123', iss: `https://${domain}/`, session_expiry: ceilingAtLogin },
        idToken: '<id_token>',
        refreshToken: '<refresh_token>',
        tokenSets: [{ audience: 'default', accessToken: 'at', scope: 'openid profile email', expiresAt: now() + 3600 }],
        sessionExpiresAt: ceilingAtLogin,
        internal: { sid: 'login-sid', createdAt: now() - 60 },
      } as StateData);
    }
    const client = new ServerClient({
      domain,
      clientId,
      clientSecret,
      transactionStore: new DefaultTransactionStore({ secret }),
      stateStore,
    });
    await client.mfa.verify({ mfaToken, factorType: 'otp', otp: '123456', ...options } as never);
    return (await stateStore.get('__a0_session'))!;
  };

  test.each([
    ['without session_expiry', undefined],
    ['with a later session_expiry', ceilingAtLogin + 86400],
    ['with an earlier session_expiry', ceilingAtLogin - 600],
  ])('a step-up keeps the ceiling of the login when the MFA ID token comes %s', async (_, sessionExpiry) => {
    await answerWith('user|123', sessionExpiry);

    for (const origin of [{ origin: 'refresh' }, {}]) {
      const state = await verifyOn(origin);

      expect(state.sessionExpiresAt).toBe(ceilingAtLogin);
      expect(state.user!.session_expiry).toBe(ceilingAtLogin);
    }
  });

  test('a login sets the ceiling from its own ID token', async () => {
    await answerWith('user|123', ceilingAtLogin + 86400);

    const state = await verifyOn({ origin: 'login' });

    expect(state.sessionExpiresAt).toBe(ceilingAtLogin + 86400);
  });

  test('a step-up without a session before starts one, with the ceiling of its ID token', async () => {
    await answerWith('user|123', ceilingAtLogin + 86400);

    const state = await verifyOn({ origin: 'refresh' }, false);

    expect(state.sessionExpiresAt).toBe(ceilingAtLogin + 86400);
  });

  test('a step-up that returns another user starts a fresh session, with the ceiling of its ID token', async () => {
    await answerWith('user|other', ceilingAtLogin + 86400);

    const state = await verifyOn({ origin: 'refresh' });

    expect(state.user!.sub).toBe('user|other');
    expect(state.sessionExpiresAt).toBe(ceilingAtLogin + 86400);
  });
});
