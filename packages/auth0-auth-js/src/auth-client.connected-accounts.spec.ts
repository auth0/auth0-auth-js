import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthClient } from './auth-client.js';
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
});
