import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { createHash } from 'node:crypto';
import * as oidcClient from 'openid-client';
import { ConnectedAccountsClient } from './connected-accounts-client.js';
import {
  ConnectedAccountsCompleteError,
  ConnectedAccountsConnectError,
  ConnectedAccountsDeleteError,
  ConnectedAccountsListError,
} from './errors.js';

const domain = 'auth0.local';
const accessToken = 'test-access-token';
const connectUrl = `https://${domain}/me/v1/connected-accounts/connect`;
const completeUrl = `https://${domain}/me/v1/connected-accounts/complete`;
const accountsUrl = `https://${domain}/me/v1/connected-accounts/accounts`;
const accountUrl = (id: string) => `https://${domain}/me/v1/connected-accounts/accounts/${id}`;
const NONCE = 'server-nonce-1';

const configuration = new oidcClient.Configuration(
  {
    issuer: `https://${domain}/`,
    token_endpoint: `https://${domain}/oauth/token`,
    dpop_signing_alg_values_supported: ['ES256'],
  },
  'test-client-id'
);

const createClient = () => new ConnectedAccountsClient({ domain, getConfiguration: () => Promise.resolve(configuration) });

const proofClaims = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString());
const s256 = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

const problem = {
  type: 'https://auth0.com/api-errors/A0E-400-0001',
  title: 'Invalid Request',
  detail: 'The connection is not enabled for connected accounts.',
  status: 400,
  validation_errors: [{ detail: 'must be a known connection', field: 'connection', pointer: '/connection' }],
};

const server = setupServer();

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

describe('ConnectedAccountsClient', () => {
  describe('connect', () => {
    const answerConnect = (captured: { request?: Request; body?: Record<string, unknown> } = {}) =>
      server.use(
        http.post(connectUrl, async ({ request }) => {
          captured.request = request.clone();
          captured.body = (await request.json()) as Record<string, unknown>;
          return HttpResponse.json(
            {
              auth_session: 'auth-session-1',
              connect_uri: `https://${domain}/connect`,
              connect_params: { ticket: 'ticket 1' },
              expires_in: 300,
            },
            { status: 201 }
          );
        })
      );

    test('sends a Bearer request and maps the response, generating PKCE and state', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);

      const result = await createClient().connect({
        accessToken,
        connection: 'google-oauth2',
        redirectUri: 'https://app.example.com/callback',
        scopes: ['https://www.googleapis.com/auth/calendar'],
        authorizationParams: { access_type: 'offline' },
      });

      expect(captured.request!.headers.get('authorization')).toBe(`Bearer ${accessToken}`);
      expect(captured.request!.headers.get('content-type')).toContain('application/json');
      expect(captured.body).toEqual({
        connection: 'google-oauth2',
        redirect_uri: 'https://app.example.com/callback',
        state: result.state,
        code_challenge: s256(result.codeVerifier),
        code_challenge_method: 'S256',
        scopes: ['https://www.googleapis.com/auth/calendar'],
        authorization_params: { access_type: 'offline' },
      });
      expect(result.state.length).toBeGreaterThan(0);
      expect(result.codeVerifier.length).toBeGreaterThanOrEqual(43);
      expect(result.authSession).toBe('auth-session-1');
      expect(result.expiresIn).toBe(300);
      expect(result.connectUrl).toBeInstanceOf(URL);
      expect(result.connectUrl.origin + result.connectUrl.pathname).toBe(`https://${domain}/connect`);
      expect(result.connectUrl.searchParams.get('ticket')).toBe('ticket 1');
    });

    test('generates a different state and code verifier on every call', async () => {
      answerConnect();
      const options = { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' };

      const first = await createClient().connect(options);
      const second = await createClient().connect(options);

      expect(first.state).not.toBe(second.state);
      expect(first.codeVerifier).not.toBe(second.codeVerifier);
    });

    test('asks for JSON', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);

      await createClient().connect({
        accessToken,
        connection: 'google-oauth2',
        redirectUri: 'https://app.example.com/callback',
      });

      expect(captured.request!.headers.get('accept')).toBe('application/json');
    });

    test.each([
      ['no auth_session', { connect_uri: 'https://auth0.local/connect', connect_params: { ticket: 't' }, expires_in: 1 }],
      ['no connect_uri', { auth_session: 'a', connect_params: { ticket: 't' }, expires_in: 1 }],
      ['no ticket', { auth_session: 'a', connect_uri: 'https://auth0.local/connect', connect_params: {}, expires_in: 1 }],
      ['no connect_params', { auth_session: 'a', connect_uri: 'https://auth0.local/connect', expires_in: 1 }],
    ])('throws ConnectedAccountsConnectError for a response with %s', async (_, body) => {
      server.use(http.post(connectUrl, () => HttpResponse.json(body, { status: 201 })));

      const error = (await createClient()
        .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.message).toBe('Auth0 returned an unexpected response when starting to connect the account.');
    });

    test.each([
      ['missing', undefined],
      ['not a number', '300'],
      ['not finite', null],
    ])('has no expiresIn when expires_in is %s', async (_, expiresIn) => {
      server.use(
        http.post(connectUrl, () =>
          HttpResponse.json(
            {
              auth_session: 'a',
              connect_uri: `https://${domain}/connect`,
              connect_params: { ticket: 't' },
              ...(expiresIn !== undefined && { expires_in: expiresIn }),
            },
            { status: 201 }
          )
        )
      );

      const result = await createClient().connect({
        accessToken,
        connection: 'google-oauth2',
        redirectUri: 'https://app.example.com/callback',
      });

      expect(result.expiresIn).toBeUndefined();
    });

    test('always generates its own PKCE code verifier and state', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);

      // The options have no `state` or `codeVerifier`: a value passed anyway (from JavaScript) is not used.
      const result = await createClient().connect({
        accessToken,
        connection: 'google-oauth2',
        redirectUri: 'https://app.example.com/callback',
        state: 'my-state',
        codeVerifier: 'a',
      } as Parameters<ConnectedAccountsClient['connect']>[0]);

      expect(result.state).not.toBe('my-state');
      expect(result.codeVerifier).not.toBe('a');
      // RFC 7636: 43 to 128 characters of the unreserved set.
      expect(result.codeVerifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
      expect(captured.body!.state).toBe(result.state);
      expect(captured.body!.code_challenge).toBe(s256(result.codeVerifier));
    });

    test('leaves scopes and authorization_params out when not given', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);

      await createClient().connect({
        accessToken,
        connection: 'google-oauth2',
        redirectUri: 'https://app.example.com/callback',
      });

      expect(captured.body).not.toHaveProperty('scopes');
      expect(captured.body).not.toHaveProperty('authorization_params');
    });

    test('throws ConnectedAccountsConnectError with the problem details of an error response', async () => {
      server.use(http.post(connectUrl, () => HttpResponse.json(problem, { status: 400 })));

      const error = await createClient()
        .connect({ accessToken, connection: 'nope', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      const e = error as ConnectedAccountsConnectError;
      expect(e.name).toBe('ConnectedAccountsConnectError');
      expect(e.code).toBe('connected_accounts_connect_error');
      expect(e.message).toBe(problem.detail);
      expect(e.statusCode).toBe(400);
      expect(e.cause).toEqual(
        expect.objectContaining({
          type: problem.type,
          title: problem.title,
          detail: problem.detail,
          status: 400,
          validation_errors: problem.validation_errors,
        })
      );
      expect(e.body).toContain('Invalid Request');
      // `cause` holds the problem details only: the body and the headers have their own fields on the error.
      expect(e.cause).not.toHaveProperty('body');
      expect(e.cause).not.toHaveProperty('headers');
      expect(e.cause).not.toHaveProperty('statusCode');
    });

    test('throws ConnectedAccountsConnectError for an error response that is not JSON', async () => {
      server.use(http.post(connectUrl, () => new HttpResponse('Bad gateway', { status: 502 })));

      const error = (await createClient()
        .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.statusCode).toBe(502);
      expect(error.body).toBe('Bad gateway');
      expect(error.message).toBe('Failed to start connecting the account.');
    });

    test('does not leak sensitive response headers into the error', async () => {
      server.use(
        http.post(connectUrl, () =>
          HttpResponse.json(problem, { status: 400, headers: { 'set-cookie': 'a=b', 'x-request-id': 'req-1' } })
        )
      );

      const error = (await createClient()
        .connect({ accessToken, connection: 'nope', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error.headers?.get('x-request-id')).toBe('req-1');
      expect(error.headers?.has('set-cookie')).toBe(false);
    });

    test('wraps a transport failure in ConnectedAccountsConnectError, and keeps the original error', async () => {
      server.use(http.post(connectUrl, () => HttpResponse.error()));

      const error = (await createClient()
        .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.originalError).toBeInstanceOf(Error);
      // What went wrong stays readable on `cause`, as it is for an error response.
      expect(error.cause?.error).toBe((error.originalError as Error).name);
      expect(error.cause?.error_description).toBe((error.originalError as Error).message);
      expect(error.message).toBe((error.originalError as Error).message);
    });

    test('keeps the original error of a request that could not be made', async () => {
      const error = (await createClient()
        .connect({ accessToken: '', connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.originalError).toBeInstanceOf(Error);
      expect(error.message).toBe((error.originalError as Error).message);
    });

    test('has no original error for an error response', async () => {
      server.use(http.post(connectUrl, () => HttpResponse.json(problem, { status: 400 })));

      const error = (await createClient()
        .connect({ accessToken, connection: 'nope', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error.originalError).toBeUndefined();
    });

    test('keeps the status and headers when the connection drops while the error body is read', async () => {
      server.use(
        http.post(connectUrl, () => {
          const body = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"title":'));
              controller.error(new Error('connection dropped'));
            },
          });
          return new HttpResponse(body, { status: 502, headers: { 'x-request-id': 'req-3' } });
        })
      );

      const error = (await createClient()
        .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.statusCode).toBe(502);
      expect(error.headers?.get('x-request-id')).toBe('req-3');
      expect(error.body).toBeUndefined();
      expect(error.message).toBe('Failed to start connecting the account.');
    });

    describe('the connect_uri', () => {
      const answerWith = (connectUri: string) =>
        server.use(
          http.post(connectUrl, () =>
            HttpResponse.json(
              { auth_session: 'a', connect_uri: connectUri, connect_params: { ticket: 't' }, expires_in: 1 },
              { status: 201 }
            )
          )
        );

      test.each([
        ['not a URL', 'not a url'],
        ['a javascript: URL', 'javascript:alert(1)//'],
        ['a data: URL', 'data:text/html,hi'],
        ['an http: URL', 'http://auth0.local/connect'],
      ])('is refused when it is %s', async (_, connectUri) => {
        answerWith(connectUri);

        const error = (await createClient()
          .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
          .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

        expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
        expect(error.message).toBe('Auth0 returned a connect_uri that is not an https URL.');
        // The ticket must not end up on such a URL: nothing is returned.
      });

      test('keeps the original error of a connect_uri that cannot be parsed', async () => {
        answerWith('not a url');

        const error = (await createClient()
          .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
          .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

        expect(error.originalError).toBeInstanceOf(TypeError);
      });

      test('is accepted when it is an https URL, with a query of its own kept', async () => {
        answerWith('https://auth0.local/connect?x=1');

        const result = await createClient().connect({
          accessToken,
          connection: 'google-oauth2',
          redirectUri: 'https://app.example.com/callback',
        });

        expect(result.connectUrl.searchParams.get('x')).toBe('1');
        expect(result.connectUrl.searchParams.get('ticket')).toBe('t');
      });
    });

    describe('a response with a WWW-Authenticate challenge', () => {
      test('keeps the problem details and the challenge', async () => {
        server.use(
          http.post(connectUrl, () =>
            HttpResponse.json(
              { ...problem, title: 'Unauthorized', detail: 'The access token expired.', status: 401 },
              {
                status: 401,
                headers: {
                  'WWW-Authenticate': 'Bearer error="invalid_token", error_description="The token expired"',
                  'x-request-id': 'req-2',
                },
              }
            )
          )
        );

        const error = (await createClient()
          .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
          .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

        expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
        expect(error.statusCode).toBe(401);
        expect(error.message).toBe('The access token expired.');
        expect(error.cause).toEqual(
          expect.objectContaining({
            title: 'Unauthorized',
            detail: 'The access token expired.',
            error: 'invalid_token',
            error_description: 'The token expired',
          })
        );
        expect(error.body).toContain('The access token expired.');
        expect(error.headers?.get('x-request-id')).toBe('req-2');
      });

      test('uses the challenge as the message when the body has no problem details', async () => {
        server.use(
          http.post(
            connectUrl,
            () =>
              new HttpResponse(null, {
                status: 403,
                headers: { 'WWW-Authenticate': 'Bearer error="insufficient_scope", error_description="Needs create:me:connected_accounts"' },
              })
          )
        );

        const error = (await createClient()
          .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
          .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

        expect(error.statusCode).toBe(403);
        expect(error.message).toBe('Needs create:me:connected_accounts');
        expect(error.cause?.error).toBe('insufficient_scope');
      });

      test('tells a DPoP token sent without a key pair apart', async () => {
        server.use(
          http.post(
            connectUrl,
            () =>
              new HttpResponse(null, {
                status: 401,
                headers: { 'WWW-Authenticate': 'DPoP error="invalid_token", error_description="DPoP proof required"' },
              })
          )
        );

        const error = (await createClient()
          .connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' })
          .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

        expect(error.cause?.error).toBe('invalid_token');
        expect(error.message).toBe('DPoP proof required');
      });
    });

    test('sends a DPoP proof bound to the access token when a key pair is given', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await createClient().connect(
        { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' },
        { dpopKeyPair }
      );

      expect(captured.request!.headers.get('authorization')).toBe(`DPoP ${accessToken}`);
      const claims = proofClaims(captured.request!.headers.get('dpop')!);
      expect(claims.htm).toBe('POST');
      expect(claims.htu).toBe(connectUrl);
      expect(claims.ath).toBe(s256(accessToken));
    });

    test('retries once with the DPoP nonce the server asks for', async () => {
      const proofs: (string | null)[] = [];
      server.use(
        http.post(connectUrl, ({ request }) => {
          const proof = request.headers.get('dpop');
          proofs.push(proof);
          if (!proof || proofClaims(proof).nonce !== NONCE) {
            return HttpResponse.json(
              { error: 'use_dpop_nonce', error_description: 'nonce required' },
              { status: 401, headers: { 'DPoP-Nonce': NONCE, 'WWW-Authenticate': 'DPoP error="use_dpop_nonce"' } }
            );
          }
          return HttpResponse.json(
            { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
            { status: 201 }
          );
        })
      );
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const result = await createClient().connect(
        { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' },
        { dpopKeyPair }
      );

      expect(result.authSession).toBe('a');
      expect(proofs).toHaveLength(2);
      expect(proofClaims(proofs[0]!).nonce).toBeUndefined();
      expect(proofClaims(proofs[1]!).nonce).toBe(NONCE);
    });

    test('gives up after one nonce retry', async () => {
      let calls = 0;
      server.use(
        http.post(connectUrl, () => {
          calls++;
          return HttpResponse.json(
            { error: 'use_dpop_nonce', error_description: 'nonce required' },
            { status: 401, headers: { 'DPoP-Nonce': NONCE, 'WWW-Authenticate': 'DPoP error="use_dpop_nonce"' } }
          );
        })
      );
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      const error = (await createClient()
        .connect(
          { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' },
          { dpopKeyPair }
        )
        .catch((e: unknown) => e)) as ConnectedAccountsConnectError;

      expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
      expect(error.statusCode).toBe(401);
      expect(error.cause?.error).toBe('use_dpop_nonce');
      expect(calls).toBe(2);
    });

    test('applies the per-request headers and signal through the configuration it is given', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      answerConnect(captured);
      const seen: RequestOptionsSeen = {};
      const client = new ConnectedAccountsClient({
        domain,
        getConfiguration: (requestOptions) => {
          seen.requestOptions = requestOptions;
          return Promise.resolve(configuration);
        },
      });
      const signal = new AbortController().signal;

      await client.connect(
        { accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' },
        { signal, headers: { 'x-trace': '1' } }
      );

      expect(seen.requestOptions?.signal).toBe(signal);
      expect(seen.requestOptions?.headers).toEqual({ 'x-trace': '1' });
    });
  });

  describe('complete', () => {
    test('sends the connect code and auth session, and maps the connected account', async () => {
      const captured: { request?: Request; body?: Record<string, unknown> } = {};
      server.use(
        http.post(completeUrl, async ({ request }) => {
          captured.request = request.clone();
          captured.body = (await request.json()) as Record<string, unknown>;
          return HttpResponse.json(
            {
              id: 'cac_123',
              connection: 'google-oauth2',
              access_type: 'offline',
              scopes: ['calendar'],
              created_at: '2026-01-01T00:00:00.000Z',
              expires_at: '2026-02-01T00:00:00.000Z',
            },
            { status: 201 }
          );
        })
      );

      const result = await createClient().complete({
        accessToken,
        authSession: 'auth-session-1',
        connectCode: 'connect-code-1',
        redirectUri: 'https://app.example.com/callback',
        codeVerifier: 'verifier-1',
      });

      expect(captured.request!.headers.get('authorization')).toBe(`Bearer ${accessToken}`);
      expect(captured.body).toEqual({
        auth_session: 'auth-session-1',
        connect_code: 'connect-code-1',
        redirect_uri: 'https://app.example.com/callback',
        code_verifier: 'verifier-1',
      });
      expect(result).toEqual({
        id: 'cac_123',
        connection: 'google-oauth2',
        accessType: 'offline',
        scopes: ['calendar'],
        createdAt: '2026-01-01T00:00:00.000Z',
        expiresAt: '2026-02-01T00:00:00.000Z',
      });
    });

    test('leaves expiresAt undefined when the response has none', async () => {
      server.use(
        http.post(completeUrl, () =>
          HttpResponse.json(
            { id: 'cac_1', connection: 'c', access_type: 'offline', scopes: [], created_at: '2026-01-01T00:00:00.000Z' },
            { status: 201 }
          )
        )
      );

      const result = await createClient().complete({
        accessToken,
        authSession: 'a',
        connectCode: 'c',
        redirectUri: 'https://app.example.com/callback',
        codeVerifier: 'v',
      });

      expect(result.expiresAt).toBeUndefined();
    });

    test('throws ConnectedAccountsCompleteError with the problem details of an error response', async () => {
      server.use(http.post(completeUrl, () => HttpResponse.json({ ...problem, status: 403 }, { status: 403 })));

      const error = (await createClient()
        .complete({
          accessToken,
          authSession: 'a',
          connectCode: 'c',
          redirectUri: 'https://app.example.com/callback',
          codeVerifier: 'v',
        })
        .catch((e: unknown) => e)) as ConnectedAccountsCompleteError;

      expect(error).toBeInstanceOf(ConnectedAccountsCompleteError);
      expect(error.name).toBe('ConnectedAccountsCompleteError');
      expect(error.code).toBe('connected_accounts_complete_error');
      expect(error.statusCode).toBe(403);
      expect(error.cause?.title).toBe(problem.title);
    });

    test('sends a DPoP proof when a key pair is given', async () => {
      const captured: { request?: Request } = {};
      server.use(
        http.post(completeUrl, ({ request }) => {
          captured.request = request.clone();
          return HttpResponse.json(
            { id: 'cac_1', connection: 'c', access_type: 'offline', scopes: [], created_at: 'x' },
            { status: 201 }
          );
        })
      );
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await createClient().complete(
        { accessToken, authSession: 'a', connectCode: 'c', redirectUri: 'https://app.example.com/callback', codeVerifier: 'v' },
        { dpopKeyPair }
      );

      expect(captured.request!.headers.get('authorization')).toBe(`DPoP ${accessToken}`);
      expect(proofClaims(captured.request!.headers.get('dpop')!).htu).toBe(completeUrl);
    });
  });

  describe('delete', () => {
    test('sends a DELETE for the account and resolves with nothing', async () => {
      const captured: { request?: Request } = {};
      server.use(
        http.delete(accountUrl('cac_123'), ({ request }) => {
          captured.request = request.clone();
          return new HttpResponse(null, { status: 204 });
        })
      );

      await expect(createClient().delete({ accessToken, id: 'cac_123' })).resolves.toBeUndefined();

      expect(captured.request!.method).toBe('DELETE');
      expect(captured.request!.headers.get('authorization')).toBe(`Bearer ${accessToken}`);
    });

    test('encodes the id in the path', async () => {
      let seenUrl: string | undefined;
      server.use(
        http.delete(`https://${domain}/me/v1/connected-accounts/accounts/:id`, ({ request }) => {
          seenUrl = request.url;
          return new HttpResponse(null, { status: 204 });
        })
      );

      await createClient().delete({ accessToken, id: 'a/b c' });

      expect(seenUrl).toBe(accountUrl('a%2Fb%20c'));
    });

    test('throws ConnectedAccountsDeleteError with the problem details of an error response', async () => {
      server.use(
        http.delete(accountUrl('missing'), () =>
          HttpResponse.json({ ...problem, title: 'Not Found', detail: 'No such account.', status: 404 }, { status: 404 })
        )
      );

      const error = (await createClient()
        .delete({ accessToken, id: 'missing' })
        .catch((e: unknown) => e)) as ConnectedAccountsDeleteError;

      expect(error).toBeInstanceOf(ConnectedAccountsDeleteError);
      expect(error.name).toBe('ConnectedAccountsDeleteError');
      expect(error.code).toBe('connected_accounts_delete_error');
      expect(error.statusCode).toBe(404);
      expect(error.message).toBe('No such account.');
    });

    test.each(['', '   ', '\t\n'])('rejects a blank id %j before sending anything', async (id) => {
      // An unhandled request makes `fetch` throw, and the client would wrap that in the same error class, so the
      // error alone does not show that nothing was sent: count the requests that reach the network.
      const requests: string[] = [];
      const onRequest = ({ request }: { request: Request }) => {
        requests.push(`${request.method} ${request.url}`);
      };
      server.events.on('request:start', onRequest);

      try {
        const error = (await createClient()
          .delete({ accessToken, id })
          .catch((e: unknown) => e)) as ConnectedAccountsDeleteError;

        expect(error).toBeInstanceOf(ConnectedAccountsDeleteError);
        expect(error.message).toBe('The id of the connected account is required.');
        // Nothing was attempted, so there is no transport error behind it either.
        expect(error.originalError).toBeUndefined();
        expect(requests).toEqual([]);
      } finally {
        server.events.removeListener('request:start', onRequest);
      }
    });

    test('sends a DPoP proof when a key pair is given', async () => {
      const captured: { request?: Request } = {};
      server.use(
        http.delete(accountUrl('cac_123'), ({ request }) => {
          captured.request = request.clone();
          return new HttpResponse(null, { status: 204 });
        })
      );
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await createClient().delete({ accessToken, id: 'cac_123' }, { dpopKeyPair });

      expect(captured.request!.headers.get('authorization')).toBe(`DPoP ${accessToken}`);
      expect(proofClaims(captured.request!.headers.get('dpop')!).htm).toBe('DELETE');
    });
  });

  describe('list', () => {
    const apiAccount = (id: string) => ({
      id,
      connection: 'google-oauth2',
      access_type: 'offline',
      scopes: ['calendar'],
      created_at: '2026-01-01T00:00:00.000Z',
      expires_at: '2026-02-01T00:00:00.000Z',
      org_id: 'org_1',
    });

    test('sends a GET and maps the accounts', async () => {
      const captured: { request?: Request } = {};
      server.use(
        http.get(accountsUrl, ({ request }) => {
          captured.request = request.clone();
          return HttpResponse.json({ accounts: [apiAccount('cac_1'), { id: 'cac_2', connection: 'github' }] });
        })
      );

      const accounts = await createClient().list({ accessToken });

      expect(captured.request!.method).toBe('GET');
      expect(captured.request!.headers.get('authorization')).toBe(`Bearer ${accessToken}`);
      expect(accounts).toEqual([
        {
          id: 'cac_1',
          connection: 'google-oauth2',
          accessType: 'offline',
          scopes: ['calendar'],
          createdAt: '2026-01-01T00:00:00.000Z',
          expiresAt: '2026-02-01T00:00:00.000Z',
          orgId: 'org_1',
        },
        { id: 'cac_2', connection: 'github' },
      ]);
    });

    test('resolves to an empty list when the response has no accounts', async () => {
      server.use(http.get(accountsUrl, () => HttpResponse.json({})));

      await expect(createClient().list({ accessToken })).resolves.toEqual([]);
    });

    test('follows the next token until the last page', async () => {
      const seenNext: (string | null)[] = [];
      server.use(
        http.get(accountsUrl, ({ request }) => {
          const next = new URL(request.url).searchParams.get('next');
          seenNext.push(next);
          if (next === null) return HttpResponse.json({ accounts: [apiAccount('cac_1')], next: 'page 2' });
          if (next === 'page 2') return HttpResponse.json({ accounts: [apiAccount('cac_2')], next: 'page3' });
          return HttpResponse.json({ accounts: [apiAccount('cac_3')] });
        })
      );

      const accounts = await createClient().list({ accessToken });

      expect(accounts.map((a) => a.id)).toEqual(['cac_1', 'cac_2', 'cac_3']);
      expect(seenNext).toEqual([null, 'page 2', 'page3']);
    });

    test('throws when the server repeats a next token', async () => {
      let calls = 0;
      server.use(
        http.get(accountsUrl, () => {
          calls++;
          return HttpResponse.json({ accounts: [apiAccount(`cac_${calls}`)], next: 'same' });
        })
      );

      const error = (await createClient()
        .list({ accessToken })
        .catch((e: unknown) => e)) as ConnectedAccountsListError;

      expect(error).toBeInstanceOf(ConnectedAccountsListError);
      expect(error.message).toBe('The pagination of the connected accounts did not end.');
      // The first page, then the page of `same`, which is asked for again.
      expect(calls).toBe(2);
    });

    test('throws when the server never ends the pagination', async () => {
      let calls = 0;
      server.use(
        http.get(accountsUrl, () => {
          calls++;
          return HttpResponse.json({ accounts: [], next: `page-${calls}` });
        })
      );

      await expect(createClient().list({ accessToken })).rejects.toBeInstanceOf(ConnectedAccountsListError);
      expect(calls).toBe(100);
    });

    test('throws ConnectedAccountsListError with the problem details of an error response', async () => {
      server.use(http.get(accountsUrl, () => HttpResponse.json({ ...problem, status: 403 }, { status: 403 })));

      const error = (await createClient()
        .list({ accessToken })
        .catch((e: unknown) => e)) as ConnectedAccountsListError;

      expect(error).toBeInstanceOf(ConnectedAccountsListError);
      expect(error.name).toBe('ConnectedAccountsListError');
      expect(error.code).toBe('connected_accounts_list_error');
      expect(error.statusCode).toBe(403);
      expect(error.cause?.title).toBe(problem.title);
    });

    test('asks for a next token exactly as the server wrote it', async () => {
      const seenNext: (string | null)[] = [];
      const token = 'a b&c=d/e+f%g';
      server.use(
        http.get(accountsUrl, ({ request }) => {
          const next = new URL(request.url).searchParams.get('next');
          seenNext.push(next);
          return next === null
            ? HttpResponse.json({ accounts: [apiAccount('cac_1')], next: token })
            : HttpResponse.json({ accounts: [apiAccount('cac_2')] });
        })
      );

      const accounts = await createClient().list({ accessToken });

      expect(accounts).toHaveLength(2);
      expect(seenNext).toEqual([null, token]);
    });

    test.each([
      ['an empty next', { accounts: [], next: '' }],
      ['a null next', { accounts: [], next: null }],
    ])('ends the pagination for %s', async (_, body) => {
      let calls = 0;
      server.use(
        http.get(accountsUrl, () => {
          calls++;
          return HttpResponse.json(body);
        })
      );

      await expect(createClient().list({ accessToken })).resolves.toEqual([]);
      expect(calls).toBe(1);
    });

    describe('a response with an unexpected shape', () => {
      test.each([
        ['null', null],
        ['an array', []],
        ['a string', 'accounts'],
        ['accounts that is not an array', { accounts: {} }],
        ['an account that is null', { accounts: [null] }],
        ['an account without an id', { accounts: [{ connection: 'google-oauth2' }] }],
        ['an account without a connection', { accounts: [{ id: 'cac_1' }] }],
        ['an account with an id that is not a string', { accounts: [{ id: 1, connection: 'google-oauth2' }] }],
        ['a next that is not a string', { accounts: [], next: 2 }],
      ])('throws ConnectedAccountsListError for %s', async (_, body) => {
        server.use(http.get(accountsUrl, () => HttpResponse.json(body as never)));

        const error = (await createClient()
          .list({ accessToken })
          .catch((e: unknown) => e)) as ConnectedAccountsListError;

        expect(error).toBeInstanceOf(ConnectedAccountsListError);
        expect(error.message).toBe('Auth0 returned an unexpected response when listing the connected accounts.');
      });

      test('throws ConnectedAccountsListError for a body that is not JSON, and keeps the original error', async () => {
        server.use(http.get(accountsUrl, () => new HttpResponse('<html>', { status: 200 })));

        const error = (await createClient()
          .list({ accessToken })
          .catch((e: unknown) => e)) as ConnectedAccountsListError;

        expect(error).toBeInstanceOf(ConnectedAccountsListError);
        expect(error.originalError).toBeInstanceOf(SyntaxError);
      });
    });

    test('fails the whole call when a later page fails', async () => {
      server.use(
        http.get(accountsUrl, ({ request }) =>
          new URL(request.url).searchParams.has('next')
            ? HttpResponse.json(problem, { status: 500 })
            : HttpResponse.json({ accounts: [apiAccount('cac_1')], next: 'p2' })
        )
      );

      await expect(createClient().list({ accessToken })).rejects.toBeInstanceOf(ConnectedAccountsListError);
    });

    test('sends a DPoP proof for every page when a key pair is given', async () => {
      const proofs: string[] = [];
      server.use(
        http.get(accountsUrl, ({ request }) => {
          proofs.push(request.headers.get('dpop')!);
          return new URL(request.url).searchParams.has('next')
            ? HttpResponse.json({ accounts: [apiAccount('cac_2')] })
            : HttpResponse.json({ accounts: [apiAccount('cac_1')], next: 'p2' });
        })
      );
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await createClient().list({ accessToken }, { dpopKeyPair });

      expect(proofs).toHaveLength(2);
      expect(proofClaims(proofs[0]!).htm).toBe('GET');
      expect(proofClaims(proofs[0]!).htu).toBe(accountsUrl);
      expect(proofClaims(proofs[1]!).htu).toBe(accountsUrl);
    });
  });

  describe('audience and request URL', () => {
    test('the audience is the My Account API of the tenant', () => {
      expect(createClient().audience).toBe(`https://${domain}/me/`);
    });

    test('the audience follows the base URL of the authorization server', () => {
      const client = new ConnectedAccountsClient({
        domain,
        baseUrl: 'https://login.example.com',
        getConfiguration: () => Promise.resolve(configuration),
      });

      expect(client.audience).toBe('https://login.example.com/me/');
    });

    // `AuthClient` accepts a bare domain as it is given, so these reach the client as they are written.
    test.each([
      ['a trailing slash', 'api-tenant.auth0.local/'],
      ['a default port', 'api-tenant.auth0.local:443'],
      ['upper case', 'API-Tenant.Auth0.Local'],
    ])('the audience and the request URL are normalised for a domain with %s', async (_, bareDomain) => {
      let seenUrl: string | undefined;
      server.use(
        http.post('https://api-tenant.auth0.local/me/v1/connected-accounts/connect', ({ request }) => {
          seenUrl = request.url;
          return HttpResponse.json(
            { auth_session: 'a', connect_uri: 'https://api-tenant.auth0.local/connect', connect_params: { ticket: 't' }, expires_in: 1 },
            { status: 201 }
          );
        })
      );
      const client = new ConnectedAccountsClient({
        domain: bareDomain,
        baseUrl: `https://${bareDomain}`,
        getConfiguration: () => Promise.resolve(configuration),
      });

      expect(client.audience).toBe('https://api-tenant.auth0.local/me/');
      await client.connect({ accessToken, connection: 'google-oauth2', redirectUri: 'https://app.example.com/callback' });

      expect(seenUrl).toBe('https://api-tenant.auth0.local/me/v1/connected-accounts/connect');
    });
  });
});

type RequestOptionsSeen = { requestOptions?: { signal?: AbortSignal; headers?: Record<string, string> } };
