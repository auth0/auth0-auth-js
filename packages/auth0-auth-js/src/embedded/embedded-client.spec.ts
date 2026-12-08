import { createHash } from 'node:crypto';
import { describe, expect, test, vi } from 'vitest';
import { EmbeddedClient } from './embedded-client.js';
import { EmbeddedAuthorizeError } from './errors.js';
import { EMBEDDED_CAPABILITIES } from './types.js';
import type { EmbeddedClientOptions } from './types.js';
import type { GrantRequestFn } from '../passkey/types.js';
import {
  MissingCapturedResponseError,
  MissingClientAuthError,
  NotSupportedError,
  NotSupportedErrorCode,
  TokenByCodeError,
} from '../errors.js';
import { TokenResponse } from '../types.js';
import type { ApiResponse } from '../types.js';

const domain = 'auth0.local';
const clientId = 'test-client-id';
const clientSecret = 'test-client-secret';
const endpoint = `https://${domain}/e/authorize`;

const s256 = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

const nextBody = (authSession: string, next: unknown[], reason?: string) => ({
  error: 'insufficient_authorization',
  auth_session: authSession,
  next,
  ...(reason && { error_description: reason }),
});

const emailNext = [{ action: 'action:identify:email:v1' }];

/** What `credential.toJSON()` gives for a passkey login: every field the server's schema knows. */
const assertion = {
  id: 'cred-id',
  rawId: 'cred-id',
  type: 'public-key',
  authenticatorAttachment: 'platform',
  clientExtensionResults: { appid: true },
  response: {
    clientDataJSON: 'Y2xpZW50',
    authenticatorData: 'YXV0aA',
    signature: 'c2ln',
    userHandle: 'dXNlcg',
  },
};

/** What `credential.toJSON()` gives for a passkey created at signup: every field the server's schema knows. */
const registration = {
  id: 'new-cred',
  rawId: 'new-cred',
  type: 'public-key',
  authenticatorAttachment: 'platform',
  clientExtensionResults: { credProps: { rk: true } },
  response: {
    clientDataJSON: 'Y2xpZW50',
    attestationObject: 'YXR0ZXN0',
    transports: ['hybrid', 'internal'],
    authenticatorData: 'YXV0aA',
    publicKeyAlgorithm: -7,
    publicKey: 'cHVibGlj',
  },
};

function mockToken(): TokenResponse {
  const token = new TokenResponse('access-token', Math.floor(Date.now() / 1000) + 3600, 'id-token', 'refresh-token');
  token.tokenType = 'Bearer';
  return token;
}

function setup(overrides: Partial<EmbeddedClientOptions> = {}, respond?: () => Response | Promise<Response>) {
  const fetchMock = vi.fn<typeof fetch>(async () => (respond ? respond() : json(nextBody('session-1', emailNext), 403)));
  const grantRequest = vi.fn<GrantRequestFn>(async () => mockToken());
  const embedded = new EmbeddedClient({
    domain,
    clientId,
    clientSecret,
    customFetch: fetchMock,
    grantRequest,
    ...overrides,
  });
  return { embedded, fetchMock, grantRequest };
}

/** The last request the client sent, with its JSON body parsed. */
function sent(fetchMock: ReturnType<typeof setup>['fetchMock'], call = 0) {
  const [url, init] = fetchMock.mock.calls[call]!;
  return {
    url: String(url),
    method: init?.method,
    headers: new Headers(init?.headers),
    body: JSON.parse(init?.body as string) as Record<string, unknown>,
    signal: init?.signal,
  };
}

describe('authorize', () => {
  const options = {
    connection: 'Username-Password-Authentication',
    capabilities: ['action:identify:email:v1', 'action:verify:otp:v1'] as const,
  };

  test('posts the start request as JSON to /e/authorize', async () => {
    const { embedded, fetchMock } = setup();

    await embedded.authorize({ ...options, scope: 'openid profile', audience: 'https://api.example.com' });

    const request = sent(fetchMock);
    expect(request.url).toBe(endpoint);
    expect(request.method).toBe('POST');
    expect(request.headers.get('content-type')).toBe('application/json');
    expect(request.body).toEqual({
      client_id: clientId,
      client_secret: clientSecret,
      connection: 'Username-Password-Authentication',
      capabilities: ['action:identify:email:v1', 'action:verify:otp:v1'],
      scope: 'openid profile',
      audience: 'https://api.example.com',
      code_challenge: expect.any(String),
      code_challenge_method: 'S256',
    });
  });

  test('sends an S256 challenge of the verifier it returns, and the verifier is a valid RFC 7636 verifier', async () => {
    const { embedded, fetchMock } = setup();

    const step = await embedded.authorize(options);

    expect(step.codeVerifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
    expect(sent(fetchMock).body.code_challenge).toBe(s256(step.codeVerifier));
    expect(sent(fetchMock).body.code_challenge_method).toBe('S256');
  });

  test('never sends the verifier itself', async () => {
    const { embedded, fetchMock } = setup();

    const step = await embedded.authorize(options);

    expect(JSON.stringify(sent(fetchMock).body)).not.toContain(step.codeVerifier);
  });

  test('uses a fresh verifier for every flow', async () => {
    const { embedded } = setup();

    const first = await embedded.authorize(options);
    const second = await embedded.authorize(options);

    expect(first.codeVerifier).not.toBe(second.codeVerifier);
  });

  test('returns the first step with the verifier', async () => {
    const { embedded } = setup();

    const step = await embedded.authorize(options);

    expect(step).toEqual({
      status: 'next',
      authSession: 'session-1',
      next: [{ action: 'action:identify:email:v1' }],
      codeVerifier: expect.any(String),
    });
  });

  test('omits scope and audience when they are not given or empty', async () => {
    const { embedded, fetchMock } = setup();

    await embedded.authorize({ ...options, scope: '', audience: '' });

    expect(sent(fetchMock).body).not.toHaveProperty('scope');
    expect(sent(fetchMock).body).not.toHaveProperty('audience');
  });

  test('sends a plain copy of the capabilities, also for the frozen default list', async () => {
    const { embedded, fetchMock } = setup();

    await embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });

    expect(sent(fetchMock).body.capabilities).toEqual([...EMBEDDED_CAPABILITIES]);
    expect(Object.isFrozen(EMBEDDED_CAPABILITIES)).toBe(true);
  });

  test('sends no client secret under mTLS, even when one is configured', async () => {
    const { embedded, fetchMock } = setup({ useMtls: true });

    await embedded.authorize(options);

    expect(sent(fetchMock).body).not.toHaveProperty('client_secret');
    expect(sent(fetchMock).body.client_id).toBe(clientId);
  });

  test('works with mTLS and no secret', async () => {
    const { embedded, fetchMock } = setup({ useMtls: true, clientSecret: undefined });

    await embedded.authorize(options);

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('a client with no credentials gets MissingClientAuthError before any request', async () => {
    const { embedded, fetchMock } = setup({ clientSecret: undefined });

    await expect(embedded.authorize(options)).rejects.toBeInstanceOf(MissingClientAuthError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a client with only a client assertion key gets a precise NotSupportedError before any request', async () => {
    const { embedded, fetchMock } = setup({ clientSecret: undefined, hasClientAssertion: true });

    const error = await embedded.authorize(options).catch((e) => e);

    expect(error).toBeInstanceOf(NotSupportedError);
    expect(error.code).toBe(NotSupportedErrorCode.EMBEDDED_CLIENT_ASSERTION_NOT_SUPPORTED);
    expect(error.message).toContain('client secret or mTLS');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a client secret wins over the assertion flag', async () => {
    const { embedded, fetchMock } = setup({ hasClientAssertion: true });

    await embedded.authorize(options);

    expect(sent(fetchMock).body.client_secret).toBe(clientSecret);
  });

  test('a code at start is an invalid response that keeps the status and the headers', async () => {
    const { embedded } = setup({}, () =>
      json({ authorization_code: 'code-1' }, 200, { 'x-request-id': 'req-1', 'set-cookie': 'a=b' })
    );

    const error = await embedded.authorize(options).catch((e) => e);

    expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
    expect(error.error).toBe('invalid_response');
    expect(error.isRetryable).toBe(false);
    expect(error.statusCode).toBe(200);
    expect(error.headers.get('x-request-id')).toBe('req-1');
    expect(error.headers.get('set-cookie')).toBeNull();
  });

  test('a server error is thrown as EmbeddedAuthorizeError', async () => {
    const { embedded } = setup({}, () => json({ error: 'unauthorized_client' }, 403));

    await expect(embedded.authorize(options)).rejects.toMatchObject({
      name: 'EmbeddedAuthorizeError',
      error: 'unauthorized_client',
      statusCode: 403,
    });
  });
});

describe('steps', () => {
  const authSession = 'session-1';

  test.each([
    [
      'identify (email)',
      (c: EmbeddedClient) => c.identify({ authSession, identifier: 'jane@example.com', type: 'email' }),
      { action: 'action:identify:email:v1', email: 'jane@example.com' },
    ],
    [
      'identify (phone)',
      (c: EmbeddedClient) => c.identify({ authSession, identifier: '+14155550100', type: 'phone' }),
      { action: 'action:identify:phone:v1', phone: '+14155550100' },
    ],
    [
      'identify (username)',
      (c: EmbeddedClient) => c.identify({ authSession, identifier: 'jane', type: 'username' }),
      { action: 'action:identify:username:v1', username: 'jane' },
    ],
    [
      'challengeEmail',
      (c: EmbeddedClient) => c.challengeEmail({ authSession, index: 1 }),
      { action: 'action:challenge:email:v1', index: 1 },
    ],
    [
      'challengePhone',
      (c: EmbeddedClient) => c.challengePhone({ authSession, index: 0, deliveryMethod: 'voice' }),
      { action: 'action:challenge:phone:v1', index: 0, delivery_method: 'voice' },
    ],
    [
      'challengePush',
      (c: EmbeddedClient) => c.challengePush({ authSession, index: 2 }),
      { action: 'action:challenge:push:v1', index: 2 },
    ],
    [
      'verifyOtp (type defaults to oob)',
      (c: EmbeddedClient) => c.verifyOtp({ authSession, otp: '123456' }),
      { action: 'action:verify:otp:v1', otp: '123456', type: 'oob' },
    ],
    [
      'verifyOtp (totp)',
      (c: EmbeddedClient) => c.verifyOtp({ authSession, otp: '654321', type: 'totp' }),
      { action: 'action:verify:otp:v1', otp: '654321', type: 'totp' },
    ],
    [
      'verifyPassword',
      (c: EmbeddedClient) => c.verifyPassword({ authSession, password: 'correct horse' }),
      { action: 'action:verify:password:v1', password: 'correct horse' },
    ],
    ['verifyOob', (c: EmbeddedClient) => c.verifyOob({ authSession }), { action: 'action:verify:oob:v1' }],
    [
      'verifyRecoveryCode',
      (c: EmbeddedClient) => c.verifyRecoveryCode({ authSession, code: 'ABCD-EFGH' }),
      { action: 'action:verify:recovery-code:v1', code: 'ABCD-EFGH' },
    ],
    [
      'confirmRecoveryCode',
      (c: EmbeddedClient) => c.confirmRecoveryCode({ authSession }),
      { action: 'action:confirm:recovery-code:v1' },
    ],
    ['enrollTotp', (c: EmbeddedClient) => c.enrollTotp({ authSession }), { action: 'action:enroll:totp:v1' }],
    [
      'confirmTotp',
      (c: EmbeddedClient) => c.confirmTotp({ authSession, otp: '246810' }),
      { action: 'action:confirm:totp:v1', otp: '246810' },
    ],
    [
      'enrollPhone',
      (c: EmbeddedClient) => c.enrollPhone({ authSession, phone: '+14155550100', deliveryMethod: 'voice' }),
      { action: 'action:enroll:phone:v1', phone: '+14155550100', delivery_method: 'voice' },
    ],
    ['enrollPush', (c: EmbeddedClient) => c.enrollPush({ authSession }), { action: 'action:enroll:push:v1' }],
    [
      'enrollRecoveryCode',
      (c: EmbeddedClient) => c.enrollRecoveryCode({ authSession }),
      { action: 'action:enroll:recovery-code:v1' },
    ],
    [
      'verifyPasskey (only the fields the server knows are sent)',
      (c: EmbeddedClient) =>
        c.verifyPasskey({
          authSession,
          credential: {
            ...assertion,
            // A library can add fields the server's closed schema does not accept.
            transports: ['internal'],
            response: { ...assertion.response, transports: ['internal'] },
          } as typeof assertion,
        }),
      { action: 'action:verify:passkey:v1', authn_response: assertion },
    ],
    [
      'verifyPasskey (optional fields left out when absent)',
      (c: EmbeddedClient) =>
        c.verifyPasskey({
          authSession,
          credential: {
            id: 'cred',
            rawId: 'cred',
            type: 'public-key',
            response: { clientDataJSON: 'cd', authenticatorData: 'ad', signature: 'sig' },
          },
        }),
      {
        action: 'action:verify:passkey:v1',
        authn_response: {
          id: 'cred',
          rawId: 'cred',
          type: 'public-key',
          response: { clientDataJSON: 'cd', authenticatorData: 'ad', signature: 'sig' },
        },
      },
    ],
    [
      'verifyPasskey (a null attachment and an empty userHandle are left out)',
      (c: EmbeddedClient) =>
        c.verifyPasskey({
          authSession,
          credential: {
            ...assertion,
            authenticatorAttachment: null,
            response: { ...assertion.response, userHandle: '' },
          } as unknown as typeof assertion,
        }),
      {
        action: 'action:verify:passkey:v1',
        authn_response: {
          id: assertion.id,
          rawId: assertion.rawId,
          type: assertion.type,
          clientExtensionResults: assertion.clientExtensionResults,
          response: {
            clientDataJSON: assertion.response.clientDataJSON,
            authenticatorData: assertion.response.authenticatorData,
            signature: assertion.response.signature,
          },
        },
      },
    ],
    ['signup', (c: EmbeddedClient) => c.signup({ authSession }), { action: 'action:signup:v1' }],
    [
      'confirmSignup (with password)',
      (c: EmbeddedClient) => c.confirmSignup({ authSession, password: 'new password' }),
      { action: 'action:signup:confirm:v1', password: 'new password' },
    ],
    [
      'confirmSignup (without password)',
      (c: EmbeddedClient) => c.confirmSignup({ authSession }),
      { action: 'action:signup:confirm:v1' },
    ],
    [
      'confirmSignup (an empty password is left out)',
      (c: EmbeddedClient) => c.confirmSignup({ authSession, password: '' }),
      { action: 'action:signup:confirm:v1' },
    ],
    [
      'confirmSignup (with password and custom fields)',
      (c: EmbeddedClient) =>
        c.confirmSignup({ authSession, password: 'new password', customFields: { plan: 'pro', referrer: '' } }),
      { action: 'action:signup:confirm:v1', password: 'new password', custom_fields: { plan: 'pro', referrer: '' } },
    ],
    [
      'confirmSignup (custom fields only, even when empty)',
      (c: EmbeddedClient) => c.confirmSignup({ authSession, customFields: {} }),
      { action: 'action:signup:confirm:v1', custom_fields: {} },
    ],
    [
      'confirmSignup (a passkey: only the fields the server knows are sent)',
      (c: EmbeddedClient) =>
        c.confirmSignup({
          authSession,
          passkey: {
            ...registration,
            // A library can add fields the server's closed schema does not accept.
            extra: 'x',
            response: { ...registration.response, userHandle: 'dXNlcg', signature: 'c2ln' },
          } as typeof registration,
        }),
      { action: 'action:signup:confirm:v1', passkey: registration },
    ],
    [
      'confirmSignup (a passkey with only the required fields)',
      (c: EmbeddedClient) =>
        c.confirmSignup({
          authSession,
          passkey: { id: 'c', rawId: 'c', type: 'public-key', response: { clientDataJSON: 'cd', attestationObject: 'ao' } },
        }),
      {
        action: 'action:signup:confirm:v1',
        passkey: { id: 'c', rawId: 'c', type: 'public-key', response: { clientDataJSON: 'cd', attestationObject: 'ao' } },
      },
    ],
    [
      'confirmSignup (a passkey: optional fields of the wrong type are left out, non-text transports dropped)',
      (c: EmbeddedClient) =>
        c.confirmSignup({
          authSession,
          passkey: {
            ...registration,
            authenticatorAttachment: null,
            response: {
              ...registration.response,
              transports: ['usb', 3, ''],
              authenticatorData: '',
              publicKeyAlgorithm: 1.5,
              publicKey: null,
            },
          } as unknown as typeof registration,
        }),
      {
        action: 'action:signup:confirm:v1',
        passkey: {
          id: registration.id,
          rawId: registration.rawId,
          type: registration.type,
          clientExtensionResults: registration.clientExtensionResults,
          response: {
            clientDataJSON: registration.response.clientDataJSON,
            attestationObject: registration.response.attestationObject,
            transports: ['usb'],
          },
        },
      },
    ],
    [
      'confirmSignup (a passkey and custom fields; an empty password is left out)',
      (c: EmbeddedClient) =>
        c.confirmSignup({ authSession, password: '', passkey: registration, customFields: { plan: 'pro' } }),
      { action: 'action:signup:confirm:v1', passkey: registration, custom_fields: { plan: 'pro' } },
    ],
  ])('%s sends exactly the action fields, with no client credential', async (_name, call, fields) => {
    const { embedded, fetchMock } = setup();

    const step = await call(embedded);

    const request = sent(fetchMock);
    expect(request.url).toBe(endpoint);
    expect(request.method).toBe('POST');
    expect(request.body).toStrictEqual({ client_id: clientId, auth_session: authSession, ...fields });
    expect(step.status).toBe('next');
  });

  test.each([
    ['undefined', undefined],
    ['a string', 'credential'],
    ['an object with ArrayBuffer fields (the PublicKeyCredential itself)', {
      id: 'cred',
      rawId: new ArrayBuffer(8),
      type: 'public-key',
      response: { clientDataJSON: new ArrayBuffer(8), authenticatorData: new ArrayBuffer(8), signature: new ArrayBuffer(8) },
    }],
    ['no response', { id: 'cred', rawId: 'cred', type: 'public-key' }],
    ['without a rawId', { ...assertion, rawId: undefined }],
    ['without a type', { ...assertion, type: undefined }],
    ['without authenticatorData', { ...assertion, response: { ...assertion.response, authenticatorData: undefined } }],
    ['an empty signature', { ...assertion, response: { ...assertion.response, signature: '' } }],
    ['no id', { ...assertion, id: undefined }],
  ])('verifyPasskey rejects a credential that is %s locally and sends nothing', async (_name, credential) => {
    const { embedded, fetchMock } = setup();

    const error = await embedded.verifyPasskey({ authSession, credential: credential as never }).catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).toContain('credential.toJSON()');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ['null', null],
    ['a string', 'credential'],
    ['an object with ArrayBuffer fields (the PublicKeyCredential itself)', {
      id: 'new-cred',
      rawId: new ArrayBuffer(8),
      type: 'public-key',
      response: { clientDataJSON: new ArrayBuffer(8), attestationObject: new ArrayBuffer(8) },
    }],
    ['no response', { id: 'c', rawId: 'c', type: 'public-key' }],
    ['no id', { ...registration, id: undefined }],
    ['without a rawId', { ...registration, rawId: undefined }],
    ['without a type', { ...registration, type: '' }],
    ['an empty clientDataJSON', { ...registration, response: { ...registration.response, clientDataJSON: '' } }],
    ['without attestationObject (an assertion)', { ...assertion }],
  ])('confirmSignup rejects a passkey that is %s locally and sends nothing', async (_name, passkey) => {
    const { embedded, fetchMock } = setup();

    const error = await embedded.confirmSignup({ authSession, passkey: passkey as never }).catch((e) => e);

    expect(error).toBeInstanceOf(TypeError);
    expect(error.message).toContain('credential.toJSON()');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each(['bogus', 'constructor', 'toString', '', undefined])(
    'identify rejects type %j locally and sends nothing',
    async (type) => {
      const { embedded, fetchMock } = setup();

      await expect(
        embedded.identify({ authSession, identifier: 'x', type: type as unknown as 'email' })
      ).rejects.toThrow(TypeError);
      expect(fetchMock).not.toHaveBeenCalled();
    }
  );
});

describe('responses', () => {
  const identify = (embedded: EmbeddedClient) =>
    embedded.identify({ authSession: 'session-1', identifier: 'jane@example.com', type: 'email' });

  test('403 insufficient_authorization is a next step with the rotated session', async () => {
    const { embedded } = setup({}, () =>
      json(nextBody('session-2', [{ action: 'action:verify:otp:v1', channel: 'email' }]), 403)
    );

    expect(await identify(embedded)).toEqual({
      status: 'next',
      authSession: 'session-2',
      next: [{ action: 'action:verify:otp:v1', channel: 'email' }],
    });
  });

  test('the retryable reason is returned on the step', async () => {
    const { embedded } = setup({}, () => json(nextBody('session-3', emailNext, 'invalid_identifier_or_code'), 403));

    expect(await identify(embedded)).toMatchObject({ status: 'next', reason: 'invalid_identifier_or_code' });
  });

  test("a pre-user-registration Action's validation error keeps the flow open and carries its code and message", async () => {
    const { embedded } = setup({}, () =>
      json(
        {
          ...nextBody('session-4', [{ action: 'action:signup:confirm:v1' }], 'validation_error'),
          custom_error_code: 'domain_not_allowed',
          custom_error_message: 'Use your work email.',
        },
        403
      )
    );

    expect(await embedded.confirmSignup({ authSession: 'session-3', password: 'pw' })).toEqual({
      status: 'next',
      authSession: 'session-4',
      next: [{ action: 'action:signup:confirm:v1' }],
      reason: 'validation_error',
      customErrorCode: 'domain_not_allowed',
      customErrorMessage: 'Use your work email.',
    });
  });

  test('a non-string custom error code or message is left out of the next step', async () => {
    const { embedded } = setup({}, () =>
      json({ ...nextBody('session-4', emailNext), custom_error_code: 7, custom_error_message: null }, 403)
    );

    const step = await identify(embedded);
    expect(step).not.toHaveProperty('customErrorCode');
    expect(step).not.toHaveProperty('customErrorMessage');
  });

  test('an unknown item stays in the list, in place, next to the known ones', async () => {
    const { embedded } = setup({}, () =>
      json(nextBody('s', [{ action: 'action:future:thing:v1' }, { action: 'action:identify:email:v1' }]), 403)
    );

    expect(await identify(embedded)).toMatchObject({
      next: [{ action: 'unknown', rawAction: 'action:future:thing:v1' }, { action: 'action:identify:email:v1' }],
    });
  });

  test.each([
    ['no auth_session', { error: 'insufficient_authorization', next: emailNext }],
    ['no next', { error: 'insufficient_authorization', auth_session: 's' }],
    ['an empty next', { error: 'insufficient_authorization', auth_session: 's', next: [] }],
  ])('a 403 insufficient_authorization with %s is an invalid response', async (_name, body) => {
    const { embedded } = setup({}, () => json(body, 403));

    const error = await identify(embedded).catch((e) => e);

    expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
    expect(error).toMatchObject({ error: 'invalid_response', statusCode: 403, isRetryable: false });
  });

  test('insufficient_authorization with another status is an error, not a step', async () => {
    const { embedded } = setup({}, () => json(nextBody('s', emailNext), 400));

    await expect(identify(embedded)).rejects.toMatchObject({ error: 'insufficient_authorization', statusCode: 400 });
  });

  test('200 with an authorization_code is the final code step', async () => {
    const { embedded } = setup({}, () => json({ authorization_code: 'code-123' }));

    expect(await identify(embedded)).toEqual({ status: 'code', code: 'code-123' });
  });

  test.each([
    ['no code', {}],
    ['an empty code', { authorization_code: '' }],
    ['not JSON', 'ok'],
  ])('200 with %s is an invalid response', async (_name, body) => {
    const { embedded } = setup({}, () =>
      typeof body === 'string' ? new Response(body, { status: 200 }) : json(body)
    );

    await expect(identify(embedded)).rejects.toMatchObject({
      error: 'invalid_response',
      statusCode: 200,
      isRetryable: false,
    });
  });

  describe('errors', () => {
    const text = (body: string, status: number) => () => new Response(body, { status });

    test.each([
      ['403 access_denied', json({ error: 'access_denied', error_description: 'too_many_wrong_otp_attempts' }, 403), 'access_denied', 'too_many_wrong_otp_attempts', false],
      ['403 unauthorized_client', json({ error: 'unauthorized_client' }, 403), 'unauthorized_client', undefined, false],
      ['400 invalid_request', json({ error: 'invalid_request', error_description: 'bad field' }, 400), 'invalid_request', 'bad field', false],
      ['400 invalid_grant', json({ error: 'invalid_grant' }, 400), 'invalid_grant', undefined, false],
      ['401 invalid_client', json({ error: 'invalid_client' }, 401), 'invalid_client', undefined, false],
      ['404 with a JSON error', json({ error: 'invalid_request' }, 404), 'invalid_request', undefined, false],
      ['429 too_many_requests (attack protection)', json({ error: 'too_many_requests', error_description: 'ip_blocked' }, 429), 'too_many_requests', 'ip_blocked', false],
      ['429 access_denied (tenant limit, slow down)', json({ error: 'access_denied' }, 429, { 'retry-after': '2' }), 'access_denied', undefined, true],
      ['429 without a JSON error', new Response('Too Many Requests', { status: 429 }), 'unknown_error', undefined, true],
      ['500 server_error', json({ error: 'server_error' }, 500), 'server_error', undefined, true],
    ])('%s', async (_name, response, error, reason, isRetryable) => {
      const { embedded } = setup({}, () => response.clone());

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown).toBeInstanceOf(EmbeddedAuthorizeError);
      expect(thrown).toMatchObject({ error, reason, isRetryable, statusCode: response.status });
      expect(thrown.message).toContain(error);
      expect(thrown.cause).toEqual({ error, error_description: reason ?? '' });
    });

    test.each([
      ['a plain-text 404 means the feature is off', text('Not Found', 404), 'feature_disabled', false],
      ['a non-JSON 502 is a server error', text('Bad Gateway', 502), 'server_error', true],
      ['a non-JSON 503 is a server error', text('', 503), 'server_error', true],
      ['a non-JSON 400 is unknown', text('nope', 400), 'unknown_error', false],
      ['a JSON body without error is unknown', () => json({ message: 'x' }, 403), 'unknown_error', false],
    ])('%s', async (_name, respond, error, isRetryable) => {
      const { embedded } = setup({}, respond);

      expect(await identify(embedded).catch((e) => e)).toMatchObject({ error, isRetryable });
    });

    test('the feature_disabled message says what to check', async () => {
      const { embedded } = setup({}, text('Not Found', 404));

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown.message).toBe('Embedded Authorize is not enabled for this tenant.');
    });

    test('a denial from a post-login Action carries its custom code and message', async () => {
      const { embedded } = setup({}, () =>
        json(
          { error: 'access_denied', error_description: 'denied', custom_error_code: 'BLOCKED', custom_error_message: 'Not today' },
          403
        )
      );

      expect(await identify(embedded).catch((e) => e)).toMatchObject({
        reason: 'denied',
        customErrorCode: 'BLOCKED',
        customErrorMessage: 'Not today',
      });
    });

    test('headers are kept (Retry-After) and Set-Cookie is removed', async () => {
      const { embedded } = setup({}, () =>
        json({ error: 'too_many_requests' }, 429, { 'retry-after': '30', 'set-cookie': 'sid=secret; HttpOnly' })
      );

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown.headers.get('retry-after')).toBe('30');
      expect(thrown.headers.get('set-cookie')).toBeNull();
    });

    test('Set-Cookie is removed from an invalid_response error too', async () => {
      const { embedded } = setup({}, () =>
        json({ error: 'insufficient_authorization' }, 403, { 'x-request-id': 'req-1', 'set-cookie': 'sid=secret; HttpOnly' })
      );

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown).toMatchObject({ error: 'invalid_response', statusCode: 403 });
      expect(thrown.headers.get('x-request-id')).toBe('req-1');
      expect(thrown.headers.get('set-cookie')).toBeNull();
    });

    test('control characters and over-long text from the server stay out of the message', async () => {
      const { embedded } = setup({}, () =>
        json(
          { error: 'access_denied', error_description: `line one\nFAKE LOG LINE\r\u202e${'x'.repeat(500)}` },
          403
        )
      );

      const thrown = await identify(embedded).catch((e) => e);

      expect([...thrown.message].filter((c) => c.charCodeAt(0) < 32 || c === '\u202e')).toEqual([]);
      expect(thrown.message.length).toBeLessThan(300);
      // The field keeps what the server sent, for code that needs the exact value.
      expect(thrown.reason).toContain('FAKE LOG LINE');
    });

    test('nothing from the request or an unexpected response field is carried by the error', async () => {
      const { embedded } = setup({ clientSecret: 'SECRET-VALUE' }, () =>
        json(
          { error: 'invalid_request', error_description: 'bad', auth_session: 'LEAK-SESSION', password: 'LEAK-PASSWORD', code: 'LEAK-CODE' },
          400
        )
      );

      const thrown = await embedded.verifyOtp({ authSession: 'SENT-SESSION', otp: 'SENT-OTP' }).catch((e) => e);

      const everything = JSON.stringify({ message: thrown.message, ...thrown, cause: thrown.cause, stack: thrown.stack });
      for (const secret of ['LEAK-SESSION', 'LEAK-PASSWORD', 'LEAK-CODE', 'SENT-SESSION', 'SENT-OTP', 'SECRET-VALUE']) {
        expect(everything).not.toContain(secret);
      }
      expect(thrown).not.toHaveProperty('body');
    });
  });

  describe('network and cancellation', () => {
    test('a failed request is a retryable network_error that names nothing from the request', async () => {
      const { embedded, fetchMock } = setup({ clientSecret: 'SECRET-VALUE' });
      fetchMock.mockRejectedValue(new TypeError(`fetch failed: ${endpoint} SECRET-VALUE`));

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown).toBeInstanceOf(EmbeddedAuthorizeError);
      expect(thrown).toMatchObject({ error: 'network_error', isRetryable: true, statusCode: undefined });
      expect(thrown.reason).toBeUndefined();
      expect(thrown.message).toBe('The request to Auth0 failed.');
      expect(JSON.stringify({ ...thrown, m: thrown.message })).not.toMatch(/SECRET-VALUE|auth0\.local/);
    });

    test.each([
      ['a cause code, as undici reports it', Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }), 'ENOTFOUND'],
      ['an own code', Object.assign(new Error('x'), { code: 'ECONNRESET' }), 'ECONNRESET'],
      ['a cause code before an own code', Object.assign(new Error('x'), { code: 'EOWN', cause: { code: 'ECAUSE' } }), 'ECAUSE'],
    ])('the failure says why with %s', async (_name, rejection, code) => {
      const { embedded, fetchMock } = setup();
      fetchMock.mockRejectedValue(rejection);

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown).toMatchObject({ error: 'network_error', reason: code, isRetryable: true });
      expect(thrown.message).toBe(`The request to Auth0 failed (${code}).`);
    });

    test.each([
      ['a code with a space', 'bad code with SECRET-VALUE'],
      ['a code with a URL in it', 'https://auth0.local/x'],
      ['a code that is too long', 'E'.repeat(65)],
      ['a code that is not a string', 7],
    ])('%s is not put in the message', async (_name, code) => {
      const { embedded, fetchMock } = setup();
      fetchMock.mockRejectedValue(Object.assign(new Error('x'), { cause: { code } }));

      const thrown = await identify(embedded).catch((e) => e);

      expect(thrown.message).toBe('The request to Auth0 failed.');
      expect(thrown.reason).toBeUndefined();
    });

    test('an invalid URL is a configuration mistake, so it is not retryable', async () => {
      const { embedded, fetchMock } = setup();
      fetchMock.mockRejectedValue(Object.assign(new TypeError('Failed to parse URL'), { cause: { code: 'ERR_INVALID_URL' } }));

      expect(await identify(embedded).catch((e) => e)).toMatchObject({
        error: 'network_error',
        reason: 'ERR_INVALID_URL',
        isRetryable: false,
      });
    });

    test('a real fetch with an invalid domain is not retryable', async () => {
      const embedded = new EmbeddedClient({ domain: 'bad domain', clientId, clientSecret, grantRequest: vi.fn() });

      expect(await identify(embedded).catch((e) => e)).toMatchObject({ error: 'network_error', isRetryable: false });
    });

    test('a failure while reading the response body is a network_error', async () => {
      const { embedded, fetchMock } = setup();
      fetchMock.mockResolvedValue({
        ok: true,
        status: 200,
        headers: new Headers(),
        text: () => Promise.reject(new TypeError('terminated')),
      } as unknown as Response);

      expect(await identify(embedded).catch((e) => e)).toMatchObject({ error: 'network_error', isRetryable: true });
    });

    test.each([['a string', 'boom'], ['null', null], ['an object without a name', {}], ['an error with another name', new RangeError('r')]])(
      'a rejection with %s is a network_error',
      async (_name, rejection) => {
        const { embedded, fetchMock } = setup();
        fetchMock.mockRejectedValue(rejection);

        expect(await identify(embedded).catch((e) => e)).toMatchObject({ error: 'network_error' });
      }
    );

    test('an aborted signal reaches the caller as the original AbortError', async () => {
      const { embedded, fetchMock } = setup();
      fetchMock.mockImplementation(async (_url, init) => {
        init?.signal?.throwIfAborted();
        return json(nextBody('s', emailNext), 403);
      });
      const controller = new AbortController();
      controller.abort();

      const thrown = await embedded
        .identify({ authSession: 's', identifier: 'x', type: 'email' }, { signal: controller.signal })
        .catch((e) => e);

      expect(thrown).not.toBeInstanceOf(EmbeddedAuthorizeError);
      expect(thrown.name).toBe('AbortError');
    });

    test('an abort with a custom reason reaches the caller as that reason', async () => {
      const { embedded, fetchMock } = setup();
      const reason = new Error('custom reason');
      fetchMock.mockImplementation(async (_url, init) => {
        init?.signal?.throwIfAborted();
        return json(nextBody('s', emailNext), 403);
      });
      const controller = new AbortController();
      controller.abort(reason);

      const thrown = await embedded
        .identify({ authSession: 's', identifier: 'x', type: 'email' }, { signal: controller.signal })
        .catch((e) => e);

      expect(thrown).toBe(reason);
    });

    test('a failure after the caller aborted is not reported as a network error', async () => {
      const { embedded, fetchMock } = setup();
      const controller = new AbortController();
      const failure = new TypeError('socket closed');
      fetchMock.mockImplementation(async () => {
        controller.abort();
        throw failure;
      });

      const thrown = await embedded
        .identify({ authSession: 's', identifier: 'x', type: 'email' }, { signal: controller.signal })
        .catch((e) => e);

      expect(thrown).toBe(failure);
    });

    test('a timeout reaches the caller as the original TimeoutError', async () => {
      const { embedded, fetchMock } = setup();
      const timeout = new DOMException('The operation timed out.', 'TimeoutError');
      fetchMock.mockRejectedValue(timeout);

      expect(await identify(embedded).catch((e) => e)).toBe(timeout);
    });
  });
});

describe('request options', () => {
  test('per-request headers are sent, and Authorization is ignored', async () => {
    const { embedded, fetchMock } = setup();

    await embedded.identify(
      { authSession: 's', identifier: 'x', type: 'email' },
      { headers: { 'x-trace-id': 'trace-1', Authorization: 'Bearer nope' } }
    );

    const { headers } = sent(fetchMock);
    expect(headers.get('x-trace-id')).toBe('trace-1');
    expect(headers.get('authorization')).toBeNull();
    expect(headers.get('content-type')).toBe('application/json');
  });

  test('the per-request signal is passed to fetch', async () => {
    const { embedded, fetchMock } = setup();
    const controller = new AbortController();

    await embedded.authorize({ connection: 'db', capabilities: ['action:identify:email:v1'] }, { signal: controller.signal });

    expect(sent(fetchMock).signal).toBeDefined();
    expect(sent(fetchMock).signal?.aborted).toBe(false);
    controller.abort();
    expect(sent(fetchMock).signal?.aborted).toBe(true);
  });

  test('a per-request fetch replaces the base fetch and still sends the telemetry header', async () => {
    const { embedded, fetchMock } = setup({ telemetryConfig: { name: 'test-sdk', version: '1.2.3' } });
    const perRequest = vi.fn<typeof fetch>(async () => json(nextBody('s', emailNext), 403));

    await embedded.challengeEmail({ authSession: 's', index: 0 }, { customFetch: perRequest });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(perRequest).toHaveBeenCalledTimes(1);
    expect(new Headers(perRequest.mock.calls[0]![1]?.headers).get('auth0-client')).toBeTruthy();
  });

  test('a per-request fetch sends no telemetry header when telemetry is disabled', async () => {
    const { embedded } = setup({ telemetryConfig: { enabled: false } });
    const perRequest = vi.fn<typeof fetch>(async () => json(nextBody('s', emailNext), 403));

    await embedded.challengeEmail({ authSession: 's', index: 0 }, { customFetch: perRequest });

    expect(new Headers(perRequest.mock.calls[0]![1]?.headers).get('auth0-client')).toBeNull();
  });
});

describe('the default fetch', () => {
  test('is the global fetch, resolved at call time', async () => {
    const original = globalThis.fetch;
    const spy = vi.fn<typeof fetch>(async () => json(nextBody('s', emailNext), 403));
    // Built first and swapped afterwards, so the client cannot have captured the original.
    const embedded = new EmbeddedClient({ domain, clientId, clientSecret, grantRequest: vi.fn() });
    globalThis.fetch = spy;
    try {
      await embedded.challengeEmail({ authSession: 's', index: 0 });

      expect(spy).toHaveBeenCalledTimes(1);
      expect(String(spy.mock.calls[0]![0])).toBe(endpoint);
    } finally {
      globalThis.fetch = original;
    }
  });
});

describe('getTokenByCode', () => {
  test('exchanges the code and the verifier, and nothing else', async () => {
    const { embedded, grantRequest } = setup();

    const token = await embedded.getTokenByCode({ code: 'code-1', codeVerifier: 'verifier-1' });

    expect(token).toBeInstanceOf(TokenResponse);
    expect(token.accessToken).toBe('access-token');
    expect(grantRequest).toHaveBeenCalledTimes(1);
    const [grantType, params, requestOptions, capture] = grantRequest.mock.calls[0]!;
    expect(grantType).toBe('authorization_code');
    expect([...params.entries()]).toEqual([
      ['code', 'code-1'],
      ['code_verifier', 'verifier-1'],
    ]);
    expect(params.has('redirect_uri')).toBe(false);
    expect(requestOptions).toBeUndefined();
    expect(capture).toBeUndefined();
  });

  test('passes the request options through', async () => {
    const { embedded, grantRequest } = setup();
    const requestOptions = { headers: { 'x-trace-id': 't' } };

    await embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' }, requestOptions);

    expect(grantRequest.mock.calls[0]![2]).toBe(requestOptions);
  });

  test('fullResponse returns the envelope', async () => {
    const { embedded, grantRequest } = setup();
    const envelope: ApiResponse<TokenResponse> = { data: mockToken(), response: new Response(null, { status: 200 }) };
    grantRequest.mockResolvedValue(envelope);

    const result = await embedded.getTokenByCode({ code: 'c', codeVerifier: 'v', fullResponse: true });

    expect(result).toBe(envelope);
    expect(grantRequest.mock.calls[0]![3]).toBe(true);
  });

  test('a failed exchange is a TokenByCodeError with the status and headers, without Set-Cookie', async () => {
    const { embedded, grantRequest } = setup();
    grantRequest.mockRejectedValue(
      Object.assign(new Error('invalid_grant'), {
        error: 'invalid_grant',
        error_description: 'Invalid authorization code',
        status: 403,
        response: new Response(null, { status: 403, headers: { 'x-request-id': 'r1', 'set-cookie': 'sid=x' } }),
      })
    );

    const error = await embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' }).catch((e) => e);

    expect(error).toBeInstanceOf(TokenByCodeError);
    expect(error.message).toBe('Invalid authorization code');
    expect(error.cause).toMatchObject({ error: 'invalid_grant', error_description: 'Invalid authorization code' });
    expect(error.statusCode).toBe(403);
    expect(error.headers.get('x-request-id')).toBe('r1');
    expect(error.headers.get('set-cookie')).toBeNull();
  });

  test('a failure with no description gets a default message', async () => {
    const { embedded, grantRequest } = setup();
    grantRequest.mockRejectedValue({});

    const error = await embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' }).catch((e) => e);

    expect(error).toBeInstanceOf(TokenByCodeError);
    expect(error.message).toBe('Failed to exchange the authorization code for tokens.');
  });

  test.each([
    ['MissingCapturedResponseError', new MissingCapturedResponseError()],
    ['MissingClientAuthError', new MissingClientAuthError()],
  ])('%s is not wrapped', async (_name, error) => {
    const { embedded, grantRequest } = setup();
    grantRequest.mockRejectedValue(error);

    await expect(embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' })).rejects.toBe(error);
  });
});
