import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthClient } from './auth-client.js';
import * as oidcClient from 'openid-client';
import { createHash } from 'node:crypto';
import { ConnectedAccountsConnectError } from './connected-accounts/errors.js';

const domain = 'auth0.local';
const connectUrl = `https://${domain}/me/v1/connected-accounts/connect`;

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () =>
    HttpResponse.json({
      issuer: `https://${domain}/`,
      authorization_endpoint: `https://${domain}/authorize`,
      token_endpoint: `https://${domain}/oauth/token`,
      jwks_uri: `https://${domain}/.well-known/jwks.json`,
    })
  )
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const connectOptions = {
  accessToken: '<access_token>',
  connection: 'google-oauth2',
  redirectUri: 'https://app.example.com/callback',
};

describe('AuthClient.connectedAccounts', () => {
  test('exposes the audience of the My Account API', () => {
    const authClient = new AuthClient({ domain, clientId: '<client_id>' });

    expect(authClient.connectedAccounts.audience).toBe(`https://${domain}/me/`);
  });

  test('works for a public client, and sends the telemetry header', async () => {
    let request: Request | undefined;
    server.use(
      http.post(connectUrl, ({ request: r }) => {
        request = r.clone();
        return HttpResponse.json(
          { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
          { status: 201 }
        );
      })
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>' });

    const result = await authClient.connectedAccounts.connect(connectOptions);

    expect(result.authSession).toBe('a');
    expect(request!.headers.get('auth0-client')).toBeTruthy();
  });

  test('omits the telemetry header when telemetry is disabled', async () => {
    let request: Request | undefined;
    server.use(
      http.post(connectUrl, ({ request: r }) => {
        request = r.clone();
        return HttpResponse.json(
          { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
          { status: 201 }
        );
      })
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>', telemetry: { enabled: false } });

    await authClient.connectedAccounts.connect(connectOptions);

    expect(request!.headers.has('auth0-client')).toBe(false);
  });

  test('applies the per-request headers and abort signal', async () => {
    let request: Request | undefined;
    server.use(
      http.post(connectUrl, ({ request: r }) => {
        request = r.clone();
        return HttpResponse.json(
          { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
          { status: 201 }
        );
      })
    );
    const authClient = new AuthClient({ domain, clientId: '<client_id>' });

    await authClient.connectedAccounts.connect(connectOptions, { headers: { 'x-trace': 'trace-1' } });
    expect(request!.headers.get('x-trace')).toBe('trace-1');

    const controller = new AbortController();
    controller.abort();
    const error = (await authClient.connectedAccounts
      .connect(connectOptions, { signal: controller.signal })
      .catch((e: unknown) => e)) as ConnectedAccountsConnectError;
    expect(error).toBeInstanceOf(ConnectedAccountsConnectError);
    // The abort stays visible, for a caller that tells a cancelled request apart: `openid-client` wraps it.
    expect((error.originalError as { code?: string }).code).toBe('OAUTH_ABORT');
    expect(((error.originalError as Error).cause as Error).name).toBe('AbortError');
  });

  test('uses the custom fetch', async () => {
    const calls: string[] = [];
    const customFetch: typeof fetch = (input) => {
      const url = input instanceof Request ? input.url : String(input);
      calls.push(url);
      if (url.endsWith('/openid-configuration')) {
        return Promise.resolve(
          Response.json({
            issuer: `https://${domain}/`,
            authorization_endpoint: `https://${domain}/authorize`,
            token_endpoint: `https://${domain}/oauth/token`,
          })
        );
      }
      return Promise.resolve(
        Response.json(
          { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
          { status: 201 }
        )
      );
    };
    const authClient = new AuthClient({ domain, clientId: '<client_id>', customFetch });

    await authClient.connectedAccounts.connect(connectOptions);

    expect(calls).toContain(connectUrl);
  });

  describe('per-request options', () => {
    const answer = (captured: { request?: Request }) =>
      server.use(
        http.post(connectUrl, ({ request }) => {
          captured.request = request.clone();
          return HttpResponse.json(
            { auth_session: 'a', connect_uri: `https://${domain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
            { status: 201 }
          );
        })
      );

    test('a per-request customFetch is used, and the telemetry header is still sent', async () => {
      const captured: { request?: Request } = {};
      answer(captured);
      const used: string[] = [];
      const customFetch: typeof fetch = (input, init) => {
        used.push(input instanceof Request ? input.url : String(input));
        return fetch(input, init);
      };
      const authClient = new AuthClient({ domain, clientId: '<client_id>' });

      await authClient.connectedAccounts.connect(connectOptions, { customFetch });

      expect(used).toContain(connectUrl);
      expect(captured.request!.headers.get('auth0-client')).toBeTruthy();
    });

    test('a caller cannot replace the Authorization header or the telemetry header', async () => {
      const captured: { request?: Request } = {};
      answer(captured);
      const authClient = new AuthClient({ domain, clientId: '<client_id>' });

      await authClient.connectedAccounts.connect(connectOptions, {
        headers: { Authorization: 'Bearer EVIL', 'Auth0-Client': 'evil' },
      });

      expect(captured.request!.headers.get('authorization')).toBe('Bearer <access_token>');
      expect(captured.request!.headers.get('auth0-client')).not.toBe('evil');
    });

    test('sends a DPoP proof bound to the access token', async () => {
      const captured: { request?: Request } = {};
      answer(captured);
      const authClient = new AuthClient({ domain, clientId: '<client_id>' });
      const dpopKeyPair = await oidcClient.randomDPoPKeyPair();

      await authClient.connectedAccounts.connect(connectOptions, { dpopKeyPair });

      expect(captured.request!.headers.get('authorization')).toBe('DPoP <access_token>');
      const claims = JSON.parse(
        Buffer.from(captured.request!.headers.get('dpop')!.split('.')[1]!, 'base64url').toString()
      );
      expect(claims.htm).toBe('POST');
      expect(claims.htu).toBe(connectUrl);
      expect(claims.ath).toBe(createHash('sha256').update('<access_token>').digest('base64url'));
    });
  });

  test('works for an http domain with allowInsecureRequests, except that a connect_uri must still be https', async () => {
    const insecureDomain = 'insecure.auth0.local';
    const seen: string[] = [];
    server.use(
      http.get(`http://${insecureDomain}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `http://${insecureDomain}/`,
          authorization_endpoint: `http://${insecureDomain}/authorize`,
          token_endpoint: `http://${insecureDomain}/oauth/token`,
        })
      ),
      http.get(`http://${insecureDomain}/me/v1/connected-accounts/accounts`, ({ request }) => {
        seen.push(request.url);
        return HttpResponse.json({ accounts: [{ id: 'cac_1', connection: 'google-oauth2' }] });
      }),
      http.post(`http://${insecureDomain}/me/v1/connected-accounts/connect`, () =>
        HttpResponse.json(
          { auth_session: 'a', connect_uri: `http://${insecureDomain}/connect`, connect_params: { ticket: 't' }, expires_in: 1 },
          { status: 201 }
        )
      )
    );

    expect(() => new AuthClient({ domain: `http://${insecureDomain}`, clientId: '<client_id>' })).toThrow();

    const authClient = new AuthClient({
      domain: `http://${insecureDomain}`,
      clientId: '<client_id>',
      allowInsecureRequests: true,
    });

    await expect(authClient.connectedAccounts.list({ accessToken: '<access_token>' })).resolves.toEqual([
      { id: 'cac_1', connection: 'google-oauth2' },
    ]);
    expect(seen).toEqual([`http://${insecureDomain}/me/v1/connected-accounts/accounts`]);
    expect(authClient.connectedAccounts.audience).toBe(`http://${insecureDomain}/me/`);
    // The user is sent to this URL: it must be https, also against an http tenant.
    await expect(authClient.connectedAccounts.connect(connectOptions)).rejects.toBeInstanceOf(
      ConnectedAccountsConnectError
    );
  });
});
