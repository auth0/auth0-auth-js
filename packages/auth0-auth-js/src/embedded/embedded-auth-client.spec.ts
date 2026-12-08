import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { delay, http, HttpResponse } from 'msw';
import {
  AuthClient,
  EMBEDDED_CAPABILITIES,
  EmbeddedAuthorizeError,
  EmbeddedClient,
  MissingCapturedResponseError,
  MissingClientAuthError,
  NotSupportedError,
  TokenByCodeError,
} from '../index.js';
import * as requestFetch from '../request-fetch.js';
import { generateToken, jwks } from '../test-utils/tokens.js';

const domain = 'auth0.local';
const clientId = '<client_id>';
const clientSecret = '<client_secret>';
const authorizeUrl = `https://${domain}/e/authorize`;
const tokenUrl = `https://${domain}/oauth/token`;
const mtlsTokenUrl = `https://mtls.${domain}/oauth/token`;

const openIdConfiguration = {
  issuer: `https://${domain}/`,
  authorization_endpoint: `https://${domain}/authorize`,
  token_endpoint: tokenUrl,
  jwks_uri: `https://${domain}/.well-known/jwks.json`,
  mtls_endpoint_aliases: { token_endpoint: mtlsTokenUrl },
};

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () => HttpResponse.json(openIdConfiguration)),
  http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks }))
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

type AuthorizeCall = { body: Record<string, unknown>; headers: Headers };
type TokenCall = { form: URLSearchParams; headers: Headers };

let authorizeCalls: AuthorizeCall[];
let tokenCalls: TokenCall[];

/** Answers `/e/authorize` calls in order, recording each. */
function scriptAuthorize(...responses: Response[]) {
  const queue = [...responses];
  server.use(
    http.post(authorizeUrl, async ({ request }) => {
      authorizeCalls.push({ body: (await request.json()) as Record<string, unknown>, headers: request.headers });
      return queue.shift() ?? HttpResponse.json({ error: 'server_error' }, { status: 500 });
    })
  );
}

function scriptToken(respond: (form: URLSearchParams) => Response | Promise<Response>, url = tokenUrl) {
  server.use(
    http.post(url, async ({ request }) => {
      const form = new URLSearchParams(await request.text());
      tokenCalls.push({ form, headers: request.headers });
      return respond(form);
    })
  );
}

const next = (authSession: string, items: unknown[], reason?: string) =>
  HttpResponse.json(
    { error: 'insufficient_authorization', auth_session: authSession, next: items, ...(reason && { error_description: reason }) },
    { status: 403 }
  );

const code = (value: string) => HttpResponse.json({ authorization_code: value });

const tokens = async (overrides: { issuer?: string | false } = {}) =>
  HttpResponse.json({
    access_token: 'at_embedded',
    id_token: await generateToken(domain, 'user_embedded', clientId, overrides.issuer),
    refresh_token: 'rt_embedded',
    token_type: 'Bearer',
    expires_in: 3600,
  });

const newClient = (options: Partial<ConstructorParameters<typeof AuthClient>[0]> = {}) =>
  new AuthClient({ domain, clientId, clientSecret, ...options });

beforeEach(() => {
  authorizeCalls = [];
  tokenCalls = [];
});

describe('AuthClient.embedded', () => {
  test('the httpTimeout of the AuthClient also limits a request to /e/authorize', async () => {
    server.use(http.post(authorizeUrl, async () => {
      await delay('infinite');
      return HttpResponse.json({});
    }));

    const error = await newClient({ httpTimeout: 50 })
      .embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES })
      .catch((e) => e);

    // The timeout reaches the caller as it is: it is not a network failure that is worth retrying blindly.
    expect(error).not.toBeInstanceOf(EmbeddedAuthorizeError);
    expect(error.name).toBe('TimeoutError');
  });

  test.each([
    ['an issuer URL', { domain: `https://${domain}/` }, authorizeUrl],
    ['an http URL with allowInsecureRequests', { domain: 'http://localhost:3999', allowInsecureRequests: true }, 'http://localhost:3999/e/authorize'],
  ])('sends the start to the same server as the rest of AuthClient when domain is %s', async (_name, options, url) => {
    let calledUrl: string | undefined;
    server.use(
      http.post(url, ({ request }) => {
        calledUrl = request.url;
        return next('session-1', [{ action: 'action:identify:email:v1' }]);
      })
    );

    await newClient(options).embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });

    expect(calledUrl).toBe(url);
  });

  test('is an EmbeddedClient, and the package entry exports the public surface', () => {
    expect(newClient().embedded).toBeInstanceOf(EmbeddedClient);
    expect(EMBEDDED_CAPABILITIES).toContain('action:verify:otp:v1');
    expect(EMBEDDED_CAPABILITIES).toContain('action:verify:passkey:v1');
    expect(new EmbeddedAuthorizeError('m', { error: 'e', isRetryable: false })).toBeInstanceOf(Error);
  });

  test('EMBEDDED_CAPABILITIES has the finish action of every enrollment, so Auth0 can offer each factor', () => {
    for (const [start, finish] of [
      ['action:enroll:totp:v1', 'action:confirm:totp:v1'],
      ['action:enroll:phone:v1', 'action:verify:otp:v1'],
      ['action:enroll:push:v1', 'action:verify:oob:v1'],
      ['action:enroll:recovery-code:v1', 'action:confirm:recovery-code:v1'],
    ] as const) {
      expect(EMBEDDED_CAPABILITIES).toContain(start);
      expect(EMBEDDED_CAPABILITIES).toContain(finish);
    }
  });

  test('runs a whole flow: start, identify, verify, exchange', async () => {
    scriptAuthorize(
      next('session-1', [{ action: 'action:identify:email:v1' }]),
      next('session-2', [{ action: 'action:verify:otp:v1', channel: 'email' }]),
      code('code-1')
    );
    scriptToken(() => tokens());
    const { embedded } = newClient();

    const start = await embedded.authorize({
      connection: 'Username-Password-Authentication',
      capabilities: EMBEDDED_CAPABILITIES,
      scope: 'openid profile',
    });
    const identified = await embedded.identify({ authSession: start.authSession, identifier: 'jane@example.com', type: 'email' });
    if (identified.status !== 'next') throw new Error('expected a next step');
    const finished = await embedded.verifyOtp({ authSession: identified.authSession, otp: '123456' });
    if (finished.status !== 'code') throw new Error('expected a code');
    const token = await embedded.getTokenByCode({ code: finished.code, codeVerifier: start.codeVerifier });

    expect(authorizeCalls.map((c) => c.body.auth_session)).toEqual([undefined, 'session-1', 'session-2']);
    expect(authorizeCalls[0]!.body.client_secret).toBe(clientSecret);
    expect(authorizeCalls[1]!.body).not.toHaveProperty('client_secret');
    expect(token.accessToken).toBe('at_embedded');
    expect(token.refreshToken).toBe('rt_embedded');
    expect(token.claims?.sub).toBe('user_embedded');
  });

  test('runs an enrollment: TOTP, then the recovery code Auth0 asks for, then the exchange', async () => {
    const uri = 'otpauth://totp/acme:jane%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=acme';
    const offers = [
      { action: 'action:enroll:push:v1', app_name: 'Auth0 Guardian' },
      { action: 'action:enroll:totp:v1' },
      { action: 'action:enroll:phone:v1', delivery_methods: ['text', 'voice'] },
    ];
    scriptAuthorize(
      next('session-1', [{ action: 'action:identify:email:v1' }]),
      next('session-2', offers),
      next('session-3', [{ action: 'action:confirm:totp:v1', uri }, ...offers]),
      next('session-4', [{ action: 'action:enroll:recovery-code:v1' }]),
      next('session-5', [{ action: 'action:confirm:recovery-code:v1', new_code: 'NEWCODE123' }]),
      code('code-1')
    );
    scriptToken(() => tokens());
    const { embedded } = newClient();

    const start = await embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });
    const offered = await embedded.identify({ authSession: start.authSession, identifier: 'jane@example.com', type: 'email' });
    if (offered.status !== 'next') throw new Error('expected a next step');
    expect(offered.next).toEqual([
      { action: 'action:enroll:push:v1', appName: 'Auth0 Guardian' },
      { action: 'action:enroll:totp:v1' },
      { action: 'action:enroll:phone:v1', deliveryMethods: ['text', 'voice'] },
    ]);

    const pending = await embedded.enrollTotp({ authSession: offered.authSession });
    if (pending.status !== 'next') throw new Error('expected a next step');
    expect(pending.next[0]).toEqual({ action: 'action:confirm:totp:v1', uri });

    const recovery = await embedded.confirmTotp({ authSession: pending.authSession, otp: '123456' });
    if (recovery.status !== 'next') throw new Error('expected a next step');
    expect(recovery.next).toEqual([{ action: 'action:enroll:recovery-code:v1' }]);

    const created = await embedded.enrollRecoveryCode({ authSession: recovery.authSession });
    if (created.status !== 'next') throw new Error('expected a next step');
    expect(created.next).toEqual([{ action: 'action:confirm:recovery-code:v1', newCode: 'NEWCODE123' }]);

    const finished = await embedded.confirmRecoveryCode({ authSession: created.authSession });
    if (finished.status !== 'code') throw new Error('expected a code');
    const token = await embedded.getTokenByCode({ code: finished.code, codeVerifier: start.codeVerifier });

    expect(authorizeCalls.map((c) => [c.body.action, c.body.auth_session])).toEqual([
      [undefined, undefined],
      ['action:identify:email:v1', 'session-1'],
      ['action:enroll:totp:v1', 'session-2'],
      ['action:confirm:totp:v1', 'session-3'],
      ['action:enroll:recovery-code:v1', 'session-4'],
      ['action:confirm:recovery-code:v1', 'session-5'],
    ]);
    expect(authorizeCalls[3]!.body.otp).toBe('123456');
    expect(token.accessToken).toBe('at_embedded');
  });

  test('the exchange sends the code and the verifier from the start, authenticates the client, and sends no redirect_uri', async () => {
    scriptAuthorize(next('session-1', [{ action: 'action:identify:email:v1' }]));
    scriptToken(() => tokens());
    const { embedded } = newClient();

    const start = await embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });
    await embedded.getTokenByCode({ code: 'code-9', codeVerifier: start.codeVerifier });

    const { form } = tokenCalls[0]!;
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(form.get('code')).toBe('code-9');
    expect(form.get('code_verifier')).toBe(start.codeVerifier);
    expect(form.has('redirect_uri')).toBe(false);
    expect(form.get('client_id')).toBe(clientId);
    expect(form.get('client_secret')).toBe(clientSecret);
  });

  test('sends the Auth0-Client telemetry header, unless telemetry is turned off', async () => {
    scriptAuthorize(next('s', [{ action: 'action:identify:email:v1' }]), next('s', [{ action: 'action:identify:email:v1' }]));

    await newClient().embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });
    await newClient({ telemetry: { enabled: false } }).embedded.authorize({
      connection: 'db',
      capabilities: EMBEDDED_CAPABILITIES,
    });

    expect(authorizeCalls[0]!.headers.get('auth0-client')).toBeTruthy();
    expect(authorizeCalls[1]!.headers.get('auth0-client')).toBeNull();
  });

  test('fullResponse returns the token and the raw response', async () => {
    scriptToken(() => tokens());

    const result = await newClient().embedded.getTokenByCode({ code: 'c', codeVerifier: 'v', fullResponse: true });

    expect(result.data.accessToken).toBe('at_embedded');
    expect(result.response.status).toBe(200);
  });

  test('fullResponse throws MissingCapturedResponseError, unwrapped, when no response was captured', async () => {
    scriptToken(() => tokens());
    const original = requestFetch.createCapturingFetch;
    vi.spyOn(requestFetch, 'createCapturingFetch').mockImplementation((baseFetch) =>
      Object.assign(original(baseFetch), { getCapturedResponse: () => undefined })
    );

    try {
      await expect(
        newClient().embedded.getTokenByCode({ code: 'c', codeVerifier: 'v', fullResponse: true })
      ).rejects.toBeInstanceOf(MissingCapturedResponseError);
    } finally {
      vi.restoreAllMocks();
    }
  });

  test('a rejected exchange is a TokenByCodeError with the status', async () => {
    scriptToken(() =>
      HttpResponse.json({ error: 'invalid_grant', error_description: 'Invalid authorization code' }, { status: 403 })
    );

    const error = await newClient().embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' }).catch((e) => e);

    expect(error).toBeInstanceOf(TokenByCodeError);
    expect(error.cause.error).toBe('invalid_grant');
    expect(error.statusCode).toBe(403);
  });

  test('an ID token from another issuer is rejected', async () => {
    scriptToken(() => tokens({ issuer: 'https://evil.example/' }));

    await expect(newClient().embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' })).rejects.toBeInstanceOf(
      TokenByCodeError
    );
  });

  test('per-request headers reach the token endpoint', async () => {
    scriptToken(() => tokens());

    await newClient().embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' }, { headers: { 'x-trace-id': 'trace-7' } });

    expect(tokenCalls[0]!.headers.get('x-trace-id')).toBe('trace-7');
  });

  test('per-request headers reach /e/authorize', async () => {
    scriptAuthorize(next('s', [{ action: 'action:identify:email:v1' }]));

    await newClient().embedded.authorize(
      { connection: 'db', capabilities: EMBEDDED_CAPABILITIES },
      { headers: { 'x-trace-id': 'trace-8' } }
    );

    expect(authorizeCalls[0]!.headers.get('x-trace-id')).toBe('trace-8');
  });

  describe('client authentication', () => {
    test('a client with no credentials fails at start, before any request, and at the exchange without wrapping', async () => {
      const { embedded } = newClient({ clientSecret: undefined });

      await expect(embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES })).rejects.toBeInstanceOf(
        MissingClientAuthError
      );
      await expect(embedded.getTokenByCode({ code: 'c', codeVerifier: 'v' })).rejects.toBeInstanceOf(
        MissingClientAuthError
      );
      expect(authorizeCalls).toHaveLength(0);
      expect(tokenCalls).toHaveLength(0);
    });

    test('a client with only a private key gets a precise error at start', async () => {
      const { embedded } = newClient({ clientSecret: undefined, clientAssertionSigningKey: 'not-a-real-key' });

      const error = await embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES }).catch((e) => e);

      expect(error).toBeInstanceOf(NotSupportedError);
      expect(authorizeCalls).toHaveLength(0);
    });

    test('an mTLS client sends no secret at start and exchanges at the mTLS token endpoint', async () => {
      scriptAuthorize(next('s', [{ action: 'action:identify:email:v1' }]));
      scriptToken(() => tokens(), mtlsTokenUrl);
      const { embedded } = newClient({ useMtls: true, customFetch: (...args) => fetch(...args) });

      const start = await embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });
      await embedded.getTokenByCode({ code: 'c', codeVerifier: start.codeVerifier });

      expect(authorizeCalls[0]!.body).not.toHaveProperty('client_secret');
      expect(tokenCalls).toHaveLength(1);
    });
  });
});
