import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthClient } from './auth-client.js';
import {
  NotSupportedError,
  NotSupportedErrorCode,
  classifyTokenFailure,
  isMfaRequiredError,
  tagTokenFailure,
  toOAuth2ErrorAsync,
} from './errors.js';
import { PasskeyGetTokenError } from './passkey/errors.js';
import { PasswordlessClient } from './passwordless/passwordless-client.js';
import {
  PasswordlessChallengeError,
  PasswordlessDbGetTokenError,
  PasswordlessStartError,
} from './passwordless/errors.js';
import { generateToken, jwks } from './test-utils/tokens.js';

const domain = 'fidelity.auth0.local';
const DOWN_DOMAIN = 'down.auth0.local';
const clientId = '<client_id>';
const clientSecret = '<client_secret>';

const openIdConfiguration = (withMtlsAlias = false) => ({
  issuer: `https://${domain}/`,
  authorization_endpoint: `https://${domain}/authorize`,
  token_endpoint: `https://${domain}/oauth/token`,
  userinfo_endpoint: `https://${domain}/userinfo`,
  revocation_endpoint: `https://${domain}/oauth/revoke`,
  backchannel_authentication_endpoint: `https://${domain}/bc-authorize`,
  jwks_uri: `https://${domain}/.well-known/jwks.json`,
  ...(withMtlsAlias && {
    mtls_endpoint_aliases: { token_endpoint: `https://mtls.${domain}/oauth/token` },
  }),
});

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () => HttpResponse.json(openIdConfiguration())),
  http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks }))
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const tokenEndpoint = `https://${domain}/oauth/token`;
const authJsonError = { error: 'access_denied', error_description: 'Denied by an Action' };

const credential = {
  id: 'cred-id',
  rawId: 'cred-raw-id',
  type: 'public-key',
  response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' },
  clientExtensionResults: {},
};

const newClient = (extra: Partial<ConstructorParameters<typeof AuthClient>[0]> = {}) =>
  new AuthClient({ domain, clientId, clientSecret, ...extra });

const catchError = async <T = unknown>(promise: Promise<unknown>): Promise<T> => {
  try {
    await promise;
  } catch (e) {
    return e as T;
  }
  throw new Error('Expected the call to reject');
};

describe('toOAuth2ErrorAsync', () => {
  const withResponse = (response: Response) => {
    const err = new Error('unexpected HTTP response status code') as Error & { cause?: unknown };
    err.cause = response;
    return err;
  };

  test('reads the Auth0 error from a 5xx JSON body', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(Response.json(authJsonError, { status: 503, headers: { 'retry-after': '5' } }))
    );

    expect(result.error).toBe('access_denied');
    expect(result.error_description).toBe('Denied by an Action');
    expect(result.statusCode).toBe(503);
    expect(result.headers?.get('retry-after')).toBe('5');
  });

  test('reads the Auth0 error from a 4xx whose content type is not JSON', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(new Response(JSON.stringify(authJsonError), { status: 400, headers: { 'content-type': 'text/plain' } }))
    );

    expect(result.error).toBe('access_denied');
    expect(result.statusCode).toBe(400);
  });

  test('lifts mfa_token and mfa_requirements from an mfa_required body', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(
        new Response(
          JSON.stringify({
            error: 'mfa_required',
            error_description: 'Multifactor authentication required',
            mfa_token: 'mfa-tok',
            mfa_requirements: { challenge: [{ type: 'otp' }] },
          }),
          { status: 403, headers: { 'content-type': 'text/plain' } }
        )
      )
    );

    expect(result).toMatchObject({
      error: 'mfa_required',
      mfa_token: 'mfa-tok',
      mfa_requirements: { challenge: [{ type: 'otp' }] },
    });
  });

  test('does not lift MFA fields from a body that is not mfa_required', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(Response.json({ error: 'access_denied', mfa_token: 'nope' }, { status: 500 }))
    );

    expect(result.mfa_token).toBeUndefined();
  });

  test('keeps the error empty, and fills the status, when the body is not an Auth0 error', async () => {
    for (const body of ['Too Many Requests', '', '{"message":"nope"}', '[1,2]', '{"error":42}']) {
      const result = await toOAuth2ErrorAsync(withResponse(new Response(body, { status: 429 })));

      expect(result.error).toBe('');
      expect(result.error_description).toBe('');
      expect(result.statusCode).toBe(429);
    }
  });

  test('does not read a body that was already consumed', async () => {
    const response = new Response(JSON.stringify(authJsonError), { status: 500 });
    await response.text();

    const result = await toOAuth2ErrorAsync(withResponse(response));

    expect(result.error).toBe('');
    expect(result.statusCode).toBe(500);
  });

  test('reads the original body, so it is consumed and the error is recovered', async () => {
    const response = new Response(JSON.stringify(authJsonError), { status: 500 });

    const result = await toOAuth2ErrorAsync(withResponse(response));

    expect(result.error).toBe('access_denied');
    expect(response.bodyUsed).toBe(true);
  });

  test('gives up on a body that never ends, and cancels the stream', async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ pull: () => new Promise<void>(() => {}), cancel });
    const response = new Response(stream, { status: 503 });
    const started = Date.now();

    const result = await toOAuth2ErrorAsync(withResponse(response));

    expect(Date.now() - started).toBeLessThan(1100 + 400);
    expect(result.error).toBe('');
    expect(result.statusCode).toBe(503);
    expect(cancel).toHaveBeenCalled();
  });

  test('treats a body larger than 64 KiB as not an error body, even when it is valid JSON', async () => {
    const body = JSON.stringify({ error: 'access_denied', padding: 'x'.repeat(64 * 1024) });
    expect(body.length).toBeGreaterThan(64 * 1024);

    const result = await toOAuth2ErrorAsync(withResponse(new Response(body, { status: 500 })));

    expect(result.error).toBe('');
    expect(result.statusCode).toBe(500);
  });

  test('recovers a small error body that is sent as text/html', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(
        new Response(JSON.stringify({ error: 'access_denied' }), { status: 403, headers: { 'content-type': 'text/html' } })
      )
    );

    expect(result.error).toBe('access_denied');
    expect(result.statusCode).toBe(403);
  });

  test('leaves the error empty when the body was already used', async () => {
    const response = new Response(JSON.stringify({ error: 'access_denied' }), { status: 500 });
    await response.arrayBuffer();

    const result = await toOAuth2ErrorAsync(withResponse(response));

    expect(result.error).toBe('');
    expect(result.statusCode).toBe(500);
  });

  test('does not overwrite an error that toOAuth2Error already read', async () => {
    const err = Object.assign(new Error('boom'), {
      error: 'invalid_grant',
      error_description: 'expired',
      status: 403,
      cause: Response.json(authJsonError, { status: 500 }),
    });

    const result = await toOAuth2ErrorAsync(err);

    expect(result.error).toBe('invalid_grant');
    expect(result.error_description).toBe('expired');
    expect(result.statusCode).toBe(403);
  });

  test('does not copy set-cookie onto the result', async () => {
    const result = await toOAuth2ErrorAsync(
      withResponse(Response.json(authJsonError, { status: 500, headers: { 'set-cookie': 'sid=secret', 'x-id': '1' } }))
    );

    expect(result.headers?.has('set-cookie')).toBe(false);
    expect(result.headers?.get('x-id')).toBe('1');
  });

  describe('retryFields', () => {
    const invalidGrant = (body: unknown) =>
      withResponse(new Response(JSON.stringify(body), { status: 403, headers: { 'content-type': 'text/plain' } }));

    test('recovers auth_session and verification_required from an invalid_grant body', async () => {
      const result = await toOAuth2ErrorAsync(
        invalidGrant({ error: 'invalid_grant', auth_session: 'sess', verification_required: ['email', 'phone', 'x'] }),
        { retryFields: true }
      );

      expect(result.error).toBe('invalid_grant');
      expect(result.auth_session).toBe('sess');
      expect(result.verification_required).toEqual(['email', 'phone']);
    });

    test('recovers nothing without the option, or for an error other than invalid_grant', async () => {
      const body = { error: 'invalid_grant', auth_session: 'sess', verification_required: ['email'] };

      const without = await toOAuth2ErrorAsync(invalidGrant(body));
      expect(without.auth_session).toBeUndefined();
      expect(without.verification_required).toBeUndefined();

      const other = await toOAuth2ErrorAsync(invalidGrant({ ...body, error: 'access_denied' }), { retryFields: true });
      expect(other.auth_session).toBeUndefined();
      expect(other.verification_required).toBeUndefined();
    });
  });

  test('behaves like toOAuth2Error when the cause is not a Response', async () => {
    expect(await toOAuth2ErrorAsync(new Error('plain'))).toMatchObject({ error: '', message: 'plain' });
    expect(await toOAuth2ErrorAsync('text')).toEqual({ error: 'unknown_error', error_description: 'text' });
    expect(await toOAuth2ErrorAsync(null)).toEqual({ error: 'unknown_error', error_description: 'null' });
  });
});

describe('classifyTokenFailure', () => {
  test('classifies a missing mTLS alias', () => {
    const e = new NotSupportedError(NotSupportedErrorCode.MTLS_ENDPOINT_ALIASES_MISSING, 'x');
    expect(classifyTokenFailure(e)).toEqual({ reason: 'mtls_endpoint_aliases_missing' });
  });

  test('classifies a claim mismatch with the claim name', () => {
    const e = Object.assign(new Error('unexpected JWT claim value encountered'), {
      code: 'OAUTH_JWT_CLAIM_COMPARISON_FAILED',
      cause: { cause: { claim: 'iss' } },
    });
    expect(classifyTokenFailure(e)).toEqual({ reason: 'claim_mismatch', claim: 'iss' });
    expect(
      classifyTokenFailure(
        Object.assign(new Error('x'), { code: 'OAUTH_JWT_CLAIM_COMPARISON_FAILED', cause: { claim: 'aud' } })
      )
    ).toEqual({ reason: 'claim_mismatch', claim: 'aud' });
    expect(classifyTokenFailure(Object.assign(new Error('x'), { code: 'OAUTH_JWT_CLAIM_COMPARISON_FAILED' }))).toEqual({
      reason: 'claim_mismatch',
    });
  });

  test('classifies a request that did not complete as network', () => {
    const failed = new TypeError('fetch failed');
    tagTokenFailure(failed, 'network');
    expect(classifyTokenFailure(failed)).toEqual({ reason: 'network' });
    expect(classifyTokenFailure(Object.assign(new Error('t'), { code: 'OAUTH_TIMEOUT' }))).toEqual({ reason: 'network' });
    expect(classifyTokenFailure(Object.assign(new Error('a'), { code: 'OAUTH_ABORT' }))).toEqual({ reason: 'network' });
  });

  test('uses a tag set where the failing step is known', () => {
    const e = new Error('discovery failed');
    tagTokenFailure(e, 'discovery');
    expect(classifyTokenFailure(e)).toEqual({ reason: 'discovery' });
  });

  test('does not call every TypeError a network failure', () => {
    expect(classifyTokenFailure(new TypeError('Headers.set: "a\nb" is an invalid header value.'))).toBeUndefined();
  });

  test('returns undefined for an error reply from Auth0 and for non-objects', () => {
    expect(classifyTokenFailure(Object.assign(new Error('x'), { error: 'invalid_grant', status: 400 }))).toBeUndefined();
    expect(classifyTokenFailure('text')).toBeUndefined();
    expect(classifyTokenFailure(undefined)).toBeUndefined();
  });
});

describe('passkey get-token: errors Auth0 does not send as a JSON error', () => {
  test('keeps the Auth0 error from a 5xx JSON reply', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 503 })));

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.code).toBe('passkey_get_token_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.cause?.error_description).toBe('Denied by an Action');
    expect(err.statusCode).toBe(503);
    expect(err.reason).toBeUndefined();
    expect(err.isRetryable).toBe(false);
  });

  test('keeps the Auth0 error from a 400 whose content type is not JSON', async () => {
    server.use(
      http.post(
        tokenEndpoint,
        () => new HttpResponse(JSON.stringify(authJsonError), { status: 400, headers: { 'content-type': 'text/plain' } })
      )
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err.cause?.error).toBe('access_denied');
    expect(err.statusCode).toBe(400);
  });

  test.each([
    ['plain text', () => new HttpResponse('Too Many Requests', { status: 429, headers: { 'retry-after': '30' } })],
    ['an empty body', () => new HttpResponse(null, { status: 429, headers: { 'retry-after': '30' } })],
    ['JSON without an error', () => HttpResponse.json({ message: 'slow down' }, { status: 429, headers: { 'retry-after': '30' } })],
  ])('keeps the 429 status and Retry-After for %s', async (_name, respond) => {
    server.use(http.post(tokenEndpoint, respond));

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.statusCode).toBe(429);
    expect(err.headers?.get('retry-after')).toBe('30');
  });

  test('still reads a regular JSON error the same way', async () => {
    server.use(
      http.post(tokenEndpoint, () =>
        HttpResponse.json({ error: 'invalid_grant', error_description: 'wrong code', auth_session: 'again' }, { status: 403 })
      )
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err.cause?.error).toBe('invalid_grant');
    expect(err.isRetryable).toBe(true);
    expect(err.statusCode).toBe(403);
    expect(err.reason).toBeUndefined();
  });

  test('reports reason "claim_mismatch" with the claim for an ID token of another audience', async () => {
    const idToken = await generateToken(domain, 'user', '<other_client>');
    server.use(
      http.post(tokenEndpoint, () =>
        HttpResponse.json({ access_token: 'at', id_token: idToken, expires_in: 3600, token_type: 'Bearer' })
      )
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBe('claim_mismatch');
    expect(err.claim).toBe('aud');
  });

  test('reports reason "claim_mismatch" for an ID token of another issuer', async () => {
    const idToken = await generateToken(domain, 'user', clientId, 'https://other.example/');
    server.use(
      http.post(tokenEndpoint, () =>
        HttpResponse.json({ access_token: 'at', id_token: idToken, expires_in: 3600, token_type: 'Bearer' })
      )
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err.reason).toBe('claim_mismatch');
    expect(err.claim).toBe('iss');
  });

  test('reports reason "network" when the token request does not complete', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.error()));

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBe('network');
  });

  test('reports reason "discovery" when the discovery document cannot be read', async () => {
    // The discovery document is cached per domain, so use a domain nothing else has discovered.
    server.use(http.get(`https://${DOWN_DOMAIN}/.well-known/openid-configuration`, () => HttpResponse.error()));

    const err = await catchError<PasskeyGetTokenError>(
      newClient({ domain: DOWN_DOMAIN }).passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBe('discovery');
  });

  test('reports reason "mtls_endpoint_aliases_missing" when mTLS has no alias to use', async () => {
    const err = await catchError<PasskeyGetTokenError>(
      newClient({ useMtls: true, customFetch: fetch }).passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBe('mtls_endpoint_aliases_missing');
  });

  test('does not call a missing client credential a discovery failure', async () => {
    const err = await catchError<PasskeyGetTokenError>(
      new AuthClient({ domain, clientId }).passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBeUndefined();
  });

  test('does not call an unreadable client assertion signing key a discovery failure', async () => {
    const err = await catchError<PasskeyGetTokenError>(
      newClient({
        clientSecret: undefined,
        clientAssertionSigningKey: 'not a PKCS8 key',
      }).passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBeUndefined();
  });

  test('does not call a header that is not valid a network failure, and sends no request', async () => {
    let requests = 0;
    server.use(
      http.post(tokenEndpoint, () => {
        requests++;
        return HttpResponse.json({});
      })
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey(
        { authSession: 's', credential },
        { headers: { 'x-trace': 'a\nb' } }
      )
    );

    expect(err).toBeInstanceOf(PasskeyGetTokenError);
    expect(err.reason).toBeUndefined();
    expect(requests).toBe(0);
  });

  describe('retry fields of a reply that is not read as JSON', () => {
    const textPlain = (body: unknown) =>
      new HttpResponse(JSON.stringify(body), { status: 403, headers: { 'content-type': 'text/plain' } });

    test('keeps a wrong one-time code retryable', async () => {
      server.use(
        http.post(tokenEndpoint, () =>
          textPlain({ error: 'invalid_grant', auth_session: 'sess', verification_required: ['email'] })
        )
      );

      const err = await catchError<PasskeyGetTokenError>(
        newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
      );

      expect(err.cause?.error).toBe('invalid_grant');
      expect(err.isRetryable).toBe(true);
      expect(err.authSession).toBe('sess');
      expect(err.verificationRequired).toEqual(['email']);
    });

    test('keeps an invalid_grant without an auth_session terminal', async () => {
      server.use(http.post(tokenEndpoint, () => textPlain({ error: 'invalid_grant' })));

      const err = await catchError<PasskeyGetTokenError>(
        newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
      );

      expect(err.cause?.error).toBe('invalid_grant');
      expect(err.isRetryable).toBe(false);
      expect(err.authSession).toBeUndefined();
    });
  });
});

describe('passwordless DB get-token: errors Auth0 does not send as a JSON error', () => {
  const get = (client = newClient()) =>
    client.passwordless.getTokenByPasswordlessDbConnection({ authSession: 's', otp: '123456' });

  test('keeps the Auth0 error and status from a 5xx JSON reply', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 503 })));

    const err = await catchError<PasswordlessDbGetTokenError>(get());

    expect(err).toBeInstanceOf(PasswordlessDbGetTokenError);
    expect(err.code).toBe('passwordless_db_get_token_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.statusCode).toBe(503);
    expect(err.reason).toBeUndefined();
  });

  test('keeps the 429 status of a plain-text reply', async () => {
    server.use(http.post(tokenEndpoint, () => new HttpResponse('Too Many Requests', { status: 429 })));

    const err = await catchError<PasswordlessDbGetTokenError>(get());

    expect(err.statusCode).toBe(429);
  });

  test('reports reason "claim_mismatch" for an ID token of another audience', async () => {
    const idToken = await generateToken(domain, 'user', '<other_client>');
    server.use(
      http.post(tokenEndpoint, () =>
        HttpResponse.json({ access_token: 'at', id_token: idToken, expires_in: 3600, token_type: 'Bearer' })
      )
    );

    const err = await catchError<PasswordlessDbGetTokenError>(get());

    expect(err.reason).toBe('claim_mismatch');
    expect(err.claim).toBe('aud');
  });

  test('reports reason "network" and reason "discovery"', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.error()));
    expect((await catchError<PasswordlessDbGetTokenError>(get())).reason).toBe('network');

    server.use(http.get(`https://${DOWN_DOMAIN}/.well-known/openid-configuration`, () => HttpResponse.error()));
    expect((await catchError<PasswordlessDbGetTokenError>(get(newClient({ domain: DOWN_DOMAIN })))).reason).toBe(
      'discovery'
    );
  });

  test('reports reason "mtls_endpoint_aliases_missing"', async () => {
    const err = await catchError<PasswordlessDbGetTokenError>(get(newClient({ useMtls: true, customFetch: fetch })));

    expect(err.reason).toBe('mtls_endpoint_aliases_missing');
  });
});

describe('other token calls read the Auth0 error from a 5xx reply', () => {
  test('the refresh token grant keeps the code and status', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 502 })));

    const err = await catchError<{ code: string; cause?: { error: string }; statusCode?: number }>(
      newClient().getTokenByRefreshToken({ refreshToken: 'rt' })
    );

    expect(err.code).toBe('token_by_refresh_token_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.statusCode).toBe(502);
  });

  test('the client credentials grant keeps the code and status', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 500 })));

    const err = await catchError<{ code: string; cause?: { error: string }; statusCode?: number }>(
      newClient().getTokenByClientCredentials({ audience: 'https://api.example/' })
    );

    expect(err.code).toBe('token_by_client_credentials_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.statusCode).toBe(500);
  });

  test('a 5xx without an Auth0 error keeps an empty error, as before', async () => {
    server.use(http.post(tokenEndpoint, () => new HttpResponse('Bad Gateway', { status: 502 })));

    const err = await catchError<{ cause?: { error: string }; statusCode?: number }>(
      newClient().getTokenByRefreshToken({ refreshToken: 'rt' })
    );

    expect(err.cause?.error).toBe('');
    expect(err.statusCode).toBe(502);
  });
});

describe('every token call reads the Auth0 error from a 5xx reply, bare and with fullResponse', () => {
  type Failure = {
    code: string;
    message: string;
    cause?: { error: string; error_description: string };
    statusCode?: number;
  };
  const url = new URL(`https://${domain}?code=123&state=xyz`);

  const calls: [string, string, (full: object) => Promise<unknown>][] = [
    [
      'getTokenForConnection',
      'token_for_connection_error',
      (full) => newClient().getTokenForConnection({ connection: 'google-oauth2', accessToken: 'at', ...full }),
    ],
    [
      'exchangeToken (Token Vault)',
      'token_exchange_error',
      (full) =>
        newClient().exchangeToken({
          connection: 'google-oauth2',
          subjectToken: 'at',
          subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
          ...full,
        }),
    ],
    [
      'exchangeToken (Custom Token Exchange)',
      'token_exchange_error',
      (full) =>
        newClient().exchangeToken({ subjectTokenType: 'urn:acme:legacy-token', subjectToken: 'legacy', ...full }),
    ],
    [
      'getTokenByMagicLinkCode',
      'token_by_code_error',
      (full) => newClient().getTokenByMagicLinkCode(url, { expectedState: 'xyz', ...full }),
    ],
    [
      'getTokenByPassword',
      'token_by_password_error',
      (full) => newClient().getTokenByPassword({ username: 'u', password: 'p', ...full }),
    ],
    [
      'getTokenByPasswordlessEmail',
      'passwordless_verify_error',
      (full) => newClient().getTokenByPasswordlessEmail({ email: 'a@b.co', code: '123456', ...full }),
    ],
    [
      'getTokenByPasswordlessSms',
      'passwordless_verify_error',
      (full) => newClient().getTokenByPasswordlessSms({ phoneNumber: '+15555550100', code: '123456', ...full }),
    ],
    [
      'getTokenByRefreshToken',
      'token_by_refresh_token_error',
      (full) => newClient().getTokenByRefreshToken({ refreshToken: 'rt', ...full }),
    ],
    [
      'getTokenByClientCredentials',
      'token_by_client_credentials_error',
      (full) => newClient().getTokenByClientCredentials({ audience: 'https://api.example/', ...full }),
    ],
    [
      'mfa.verify',
      'mfa_verify_error',
      (full) => newClient().mfa.verify({ mfaToken: 'mfa-tok', factorType: 'otp', otp: '123456', ...full }),
    ],
  ];

  test.each(
    calls.flatMap(
      ([name, code, call]) =>
        [
          [name, 'bare', code, call, {}],
          [name, 'fullResponse', code, call, { fullResponse: true }],
        ] as const
    )
  )('%s keeps the Auth0 error of a 500 reply (%s)', async (_name, _mode, code, call, full) => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 500 })));

    const err = await catchError<Failure>(call(full));

    expect(err.code).toBe(code);
    expect(err.cause?.error).toBe('access_denied');
    expect(err.cause?.error_description).toBe('Denied by an Action');
    expect(err.statusCode).toBe(500);
    if (code === 'mfa_verify_error') {
      expect(err.message).toBe('Denied by an Action');
    }
  });

  test('revokeToken keeps the Auth0 error of a 500 reply', async () => {
    server.use(http.post(`https://${domain}/oauth/revoke`, () => HttpResponse.json(authJsonError, { status: 500 })));

    const err = await catchError<Failure>(newClient().revokeToken({ token: 'rt' }));

    expect(err.code).toBe('token_revocation_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.cause?.error_description).toBe('Denied by an Action');
    expect(err.statusCode).toBe(500);
  });

  test.each([false, true])(
    'getTokenByMagicLinkCode: a request that does not complete has an empty error (fullResponse: %s)',
    async (fullResponse) => {
      server.use(http.post(tokenEndpoint, () => HttpResponse.error()));

      const err = await catchError<Failure>(
        newClient().getTokenByMagicLinkCode(url, {
          expectedState: 'xyz',
          ...(fullResponse && { fullResponse: true as const }),
        })
      );

      expect(err.code).toBe('token_by_code_error');
      expect(err.cause?.error).toBe('');
    }
  );

  test.each([false, true])(
    'getTokenByMagicLinkCode: a 403 mfa_required lets the caller continue with MFA (fullResponse: %s)',
    async (fullResponse) => {
      server.use(
        http.post(tokenEndpoint, () =>
          HttpResponse.json(
            { error: 'mfa_required', error_description: 'Multifactor authentication required', mfa_token: 'mfa-tok' },
            { status: 403 }
          )
        )
      );

      const err = await catchError<{ cause?: { mfa_token?: string }; statusCode?: number }>(
        newClient().getTokenByMagicLinkCode(url, {
          expectedState: 'xyz',
          ...(fullResponse && { fullResponse: true as const }),
        })
      );

      expect(isMfaRequiredError(err)).toBe(true);
      expect(err.cause?.mfa_token).toBe('mfa-tok');
      expect(err.statusCode).toBe(403);
    }
  );
});

describe('getUserInfo reads a reply that has no WWW-Authenticate header', () => {
  test('keeps the status and Retry-After of a plain-text 429', async () => {
    server.use(
      http.get(
        `https://${domain}/userinfo`,
        () => new HttpResponse('Too Many Requests', { status: 429, headers: { 'retry-after': '9' } })
      )
    );

    const err = await catchError<{ name: string; statusCode?: number; headers?: Headers }>(
      newClient().getUserInfo({ accessToken: 'at' })
    );

    expect(err.name).toBe('UserInfoError');
    expect(err.statusCode).toBe(429);
    expect(err.headers?.get('retry-after')).toBe('9');
  });

  test('keeps the Auth0 error of a 5xx JSON reply', async () => {
    server.use(http.get(`https://${domain}/userinfo`, () => HttpResponse.json(authJsonError, { status: 503 })));

    const err = await catchError<{ statusCode?: number; cause?: { error: string } }>(
      newClient().getUserInfo({ accessToken: 'at' })
    );

    expect(err.statusCode).toBe(503);
    expect(err.cause?.error).toBe('access_denied');
  });
});

describe('passwordless start and challenge: a network failure is marked, an input refusal is not', () => {
  const standalone = () => new PasswordlessClient({ domain, clientId, clientSecret });
  const unsendableHeaders = { headers: { 'x-trace': 'a\nb' } };

  test('start: a standalone client marks a network failure too', async () => {
    server.use(http.post(`https://${domain}/passwordless/start`, () => HttpResponse.error()));

    const err = await catchError<PasswordlessStartError>(standalone().sendEmail({ email: 'a@b.co' }));

    expect(err).toBeInstanceOf(PasswordlessStartError);
    expect(err.reason).toBe('network');
  });

  test('challenge: a standalone client marks a network failure too', async () => {
    server.use(http.post(`https://${domain}/otp/challenge`, () => HttpResponse.error()));

    const err = await catchError<PasswordlessChallengeError>(
      standalone().challengeWithEmail({ email: 'a@b.co', connection: 'email' })
    );

    expect(err).toBeInstanceOf(PasswordlessChallengeError);
    expect(err.statusCode).toBe(0);
    expect(err.reason).toBe('network');
  });

  test('start: a request that cannot be sent has no reason and never reaches the server', async () => {
    const hit = vi.fn();
    server.use(
      http.post(`https://${domain}/passwordless/start`, () => {
        hit();
        return HttpResponse.json({});
      })
    );

    const err = await catchError<PasswordlessStartError>(
      newClient().passwordless.sendEmail({ email: 'a@b.co' }, unsendableHeaders)
    );

    expect(err).toBeInstanceOf(PasswordlessStartError);
    expect(err.reason).toBeUndefined();
    expect(err.message).not.toContain('network');
    expect(hit).not.toHaveBeenCalled();
  });

  test('challenge: a request that cannot be sent has no reason, keeps status 0 and never reaches the server', async () => {
    const hit = vi.fn();
    server.use(
      http.post(`https://${domain}/otp/challenge`, () => {
        hit();
        return HttpResponse.json({ auth_session: 'a' });
      })
    );

    const err = await catchError<PasswordlessChallengeError>(
      newClient().passwordless.challengeWithEmail({ email: 'a@b.co', connection: 'email' }, unsendableHeaders)
    );

    expect(err).toBeInstanceOf(PasswordlessChallengeError);
    expect(err.reason).toBeUndefined();
    expect(err.statusCode).toBe(0);
    expect(err.message).not.toContain('network');
    expect(hit).not.toHaveBeenCalled();
  });

  test('start: reason "network" when the request does not complete', async () => {
    server.use(http.post(`https://${domain}/passwordless/start`, () => HttpResponse.error()));

    const err = await catchError<PasswordlessStartError>(
      newClient().passwordless.sendEmail({ email: 'a@b.co' })
    );

    expect(err).toBeInstanceOf(PasswordlessStartError);
    expect(err.reason).toBe('network');
    expect(err.cause).toBeUndefined();
  });

  test('start: a phone number that is not E.164 has no reason', async () => {
    const err = await catchError<PasswordlessStartError>(
      newClient().passwordless.sendSms({ phoneNumber: '12345' })
    );

    expect(err).toBeInstanceOf(PasswordlessStartError);
    expect(err.reason).toBeUndefined();
  });

  test('start: an error reply from Auth0 has no reason', async () => {
    server.use(
      http.post(`https://${domain}/passwordless/start`, () =>
        HttpResponse.json({ error: 'bad.connection', error_description: 'nope' }, { status: 400 })
      )
    );

    const err = await catchError<PasswordlessStartError>(
      newClient().passwordless.sendEmail({ email: 'a@b.co' })
    );

    expect(err.reason).toBeUndefined();
    expect(err.statusCode).toBe(400);
  });

  test('challenge: reason "network" keeps status 0', async () => {
    server.use(http.post(`https://${domain}/otp/challenge`, () => HttpResponse.error()));

    const err = await catchError<PasswordlessChallengeError>(
      newClient().passwordless.challengeWithEmail({ email: 'a@b.co', connection: 'email' })
    );

    expect(err).toBeInstanceOf(PasswordlessChallengeError);
    expect(err.statusCode).toBe(0);
    expect(err.reason).toBe('network');
  });

  test('challenge: a phone number that is not E.164 keeps status 0 and has no reason', async () => {
    const err = await catchError<PasswordlessChallengeError>(
      newClient().passwordless.challengeWithPhoneNumber({ phoneNumber: '12345', connection: 'sms' })
    );

    expect(err).toBeInstanceOf(PasswordlessChallengeError);
    expect(err.statusCode).toBe(0);
    expect(err.reason).toBeUndefined();
  });
});

describe('backchannel authentication and getTokenByCode read the Auth0 error from a reply that is not a 4xx JSON', () => {
  const bcAuthorize = `https://${domain}/bc-authorize`;
  const bcRequest = { loginHint: { sub: '<sub>' }, bindingMessage: '<binding_message>' };
  type Failure = { code: string; cause?: { error: string; error_description: string }; statusCode?: number };

  const authorizeSucceeds = () =>
    http.post(bcAuthorize, () => HttpResponse.json({ auth_req_id: 'auth_req_123', interval: 0.5, expires_in: 60 }));

  test('initiateBackchannelAuthentication: a 500 access_denied from /bc-authorize is kept', async () => {
    server.use(http.post(bcAuthorize, () => HttpResponse.json(authJsonError, { status: 500 })));

    const err = await catchError<Failure>(newClient().initiateBackchannelAuthentication(bcRequest));

    expect(err.code).toBe('backchannel_authentication_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.cause?.error_description).toBe('Denied by an Action');
    expect(err.statusCode).toBe(500);
  });

  test.each([false, true])(
    'backchannelAuthentication: a 500 access_denied from /bc-authorize is kept (fullResponse: %s)',
    async (fullResponse) => {
      server.use(http.post(bcAuthorize, () => HttpResponse.json(authJsonError, { status: 500 })));

      const err = await catchError<Failure>(
        fullResponse
          ? newClient().backchannelAuthentication({ ...bcRequest, fullResponse: true })
          : newClient().backchannelAuthentication(bcRequest)
      );

      expect(err.cause?.error).toBe('access_denied');
      expect(err.statusCode).toBe(500);
    }
  );

  test.each([false, true])(
    'backchannelAuthentication: a 500 access_denied from the poll token request is kept (fullResponse: %s)',
    async (fullResponse) => {
      server.use(authorizeSucceeds(), http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 500 })));

      const err = await catchError<Failure>(
        fullResponse
          ? newClient().backchannelAuthentication({ ...bcRequest, fullResponse: true })
          : newClient().backchannelAuthentication(bcRequest)
      );

      expect(err.code).toBe('backchannel_authentication_error');
      expect(err.cause?.error).toBe('access_denied');
      expect(err.statusCode).toBe(500);
    }
  );

  test('backchannelAuthenticationGrant: a 500 access_denied from the token request is kept', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 500 })));

    const err = await catchError<Failure>(newClient().backchannelAuthenticationGrant({ authReqId: 'auth_req_123' }));

    expect(err.code).toBe('backchannel_authentication_error');
    expect(err.cause?.error).toBe('access_denied');
    expect(err.statusCode).toBe(500);
  });

  test('backchannelAuthenticationGrant: a failure that is not an HTTP reply has an empty error', async () => {
    server.use(http.post(tokenEndpoint, () => HttpResponse.error()));

    const err = await catchError<Failure>(newClient().backchannelAuthenticationGrant({ authReqId: 'auth_req_123' }));

    expect(err.cause?.error).toBe('');
    expect(err.cause?.error_description).toBe('');
  });

  test.each([false, true])(
    'getTokenByCode: a non-JSON 4xx keeps the status and an empty error (fullResponse: %s)',
    async (fullResponse) => {
      server.use(
        http.post(
          tokenEndpoint,
          () => new HttpResponse('Too Many Requests', { status: 429, headers: { 'content-type': 'text/plain' } })
        )
      );
      const url = new URL(`https://${domain}?code=123`);

      const err = await catchError<Failure>(
        fullResponse
          ? newClient().getTokenByCode(url, { codeVerifier: 'abc', fullResponse: true })
          : newClient().getTokenByCode(url, { codeVerifier: 'abc' })
      );

      expect(err.code).toBe('token_by_code_error');
      expect(err.cause?.error).toBe('');
      expect(err.statusCode).toBe(429);
    }
  );

  test.each([false, true])(
    'getTokenByCode: a 500 access_denied is kept (fullResponse: %s)',
    async (fullResponse) => {
      server.use(http.post(tokenEndpoint, () => HttpResponse.json(authJsonError, { status: 500 })));
      const url = new URL(`https://${domain}?code=123`);

      const err = await catchError<Failure>(
        fullResponse
          ? newClient().getTokenByCode(url, { codeVerifier: 'abc', fullResponse: true })
          : newClient().getTokenByCode(url, { codeVerifier: 'abc' })
      );

      expect(err.cause?.error).toBe('access_denied');
      expect(err.statusCode).toBe(500);
    }
  );
});

describe('clockSkew and clockTolerance', () => {
  const nowSeconds = () => Math.floor(Date.now() / 1000);

  // An ID token that expired a minute ago: refused by openid-client's default tolerance of 30 seconds.
  const expiredIdToken = () => generateToken(domain, 'user', clientId, undefined, nowSeconds() - 3600, nowSeconds() - 60);

  const respondWith = (idToken: string) =>
    server.use(
      http.post(tokenEndpoint, () =>
        HttpResponse.json({ access_token: 'at', id_token: idToken, expires_in: 3600, token_type: 'Bearer' })
      )
    );

  const exchange = (client: AuthClient) => client.getTokenByPassword({ username: 'u', password: 'p' });

  test('are not applied by default: an ID token that expired a minute ago is refused', async () => {
    respondWith(await expiredIdToken());

    await expect(exchange(newClient())).rejects.toThrow();
  });

  test('clockTolerance widens the accepted window', async () => {
    respondWith(await expiredIdToken());

    await expect(exchange(newClient({ clockTolerance: 120 }))).resolves.toMatchObject({ accessToken: 'at' });
  });

  test('clockSkew shifts the clock the ID token is compared against', async () => {
    respondWith(await expiredIdToken());

    // A server clock that is 5 minutes behind Auth0's sees the token as still valid.
    await expect(exchange(newClient({ clockSkew: -300 }))).resolves.toMatchObject({ accessToken: 'at' });
  });

  test.each([
    [{ clockSkew: Number.NaN }, 'clockSkew'],
    [{ clockSkew: Infinity }, 'clockSkew'],
    [{ clockTolerance: -1 }, 'clockTolerance'],
    [{ clockTolerance: Number.NaN }, 'clockTolerance'],
  ])('rejects an unusable value %j', (options, name) => {
    expect(() => newClient(options)).toThrow(new RegExp(name));
  });
});

describe('an mfa_required reply that is not read as JSON by oauth4webapi', () => {
  test('passkey get-token still lets the caller continue with MFA', async () => {
    server.use(
      http.post(
        tokenEndpoint,
        () =>
          new HttpResponse(JSON.stringify({ error: 'mfa_required', mfa_token: 'mfa-tok' }), {
            status: 403,
            headers: { 'content-type': 'text/plain' },
          })
      )
    );

    const err = await catchError<PasskeyGetTokenError>(
      newClient().passkey.getTokenByPasskey({ authSession: 's', credential })
    );

    expect(isMfaRequiredError(err)).toBe(true);
    expect(err.cause?.mfa_token).toBe('mfa-tok');
  });
});
