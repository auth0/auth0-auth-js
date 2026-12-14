import { expect, test, afterAll, beforeAll, afterEach, describe } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { AuthClient } from './auth-client.js';
import { DomainValidationError, VerifyLogoutTokenError } from './errors.js';
import { resolveAuthorizationServer } from './authorization-server.js';
import { clearGlobalCaches } from './cache-provider.js';
import { generateToken, jwks } from './test-utils/tokens.js';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
afterEach(() => server.resetHandlers());

/** Mocks an authorization server whose issuer is `issuer` and whose endpoints live under `origin`. */
const useAuthorizationServer = (origin: string, issuer: string, discoveryUrl: string) => {
  const requests: string[] = [];
  const record = (request: Request) => requests.push(`${request.method} ${request.url}`);
  server.use(
    http.get(discoveryUrl, ({ request }) => {
      record(request);
      return HttpResponse.json({
        issuer,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        revocation_endpoint: `${origin}/oauth/revoke`,
        jwks_uri: `${origin}/.well-known/jwks.json`,
      });
    }),
    http.post(`${origin}/oauth/token`, ({ request }) => {
      record(request);
      return HttpResponse.json({ access_token: '<access_token>', token_type: 'Bearer', expires_in: 3600 });
    }),
    http.post(`${origin}/oauth/revoke`, ({ request }) => {
      record(request);
      return new HttpResponse(null, { status: 200 });
    }),
    http.get(`${origin}/mfa/authenticators`, ({ request }) => {
      record(request);
      return HttpResponse.json([]);
    })
  );
  return requests;
};

const makeClient = (domain: string, allowInsecureRequests?: boolean) =>
  new AuthClient({ domain, clientId: '<client_id>', clientSecret: '<client_secret>', allowInsecureRequests });

describe('resolveAuthorizationServer', () => {
  test('a bare host is used as today', () => {
    const resolved = resolveAuthorizationServer('Example.auth0.com');
    expect(resolved.baseUrl).toBe('https://Example.auth0.com');
    expect(resolved.issuer.href).toBe('https://example.auth0.com/');
    expect(resolved.cacheKey).toBe('example.auth0.com');
    expect(resolveAuthorizationServer('localhost:3000').baseUrl).toBe('https://localhost:3000');
  });

  test.each(['https://example.auth0.com', 'https://example.auth0.com/', 'https://EXAMPLE.auth0.com'])(
    'a root URL (%s) gets a trailing slash',
    (domain) => {
      const resolved = resolveAuthorizationServer(domain);
      expect(resolved.baseUrl).toBe('https://example.auth0.com');
      expect(resolved.issuer.href).toBe('https://example.auth0.com/');
    }
  );

  test('a path issuer is kept as given, and its base URL is the origin', () => {
    const resolved = resolveAuthorizationServer('https://myorg.okta.com/oauth2/default');
    expect(resolved.issuer.href).toBe('https://myorg.okta.com/oauth2/default');
    expect(resolved.baseUrl).toBe('https://myorg.okta.com');
  });

  test('a port is kept', () => {
    expect(resolveAuthorizationServer('https://example.auth0.com:8443').issuer.href).toBe('https://example.auth0.com:8443/');
  });

  test('http requires allowInsecureRequests', () => {
    expect(() => resolveAuthorizationServer('http://localhost:3000')).toThrow(DomainValidationError);
    const resolved = resolveAuthorizationServer('http://localhost:3000', true);
    expect(resolved.baseUrl).toBe('http://localhost:3000');
    expect(resolved.issuer.href).toBe('http://localhost:3000/');
  });

  test.each([
    ['a query', 'https://example.auth0.com/?a=1'],
    ['a fragment', 'https://example.auth0.com/#a'],
    ['credentials', 'https://user:pass@example.auth0.com'],
    ['another scheme', 'ftp://example.auth0.com'],
    ['no host', 'https://'],
  ])('a URL with %s is refused', (_label, domain) => {
    expect(() => resolveAuthorizationServer(domain, true)).toThrow(DomainValidationError);
  });

  test.each(['', 'ho st', '[::1'])(
    'a bare host that cannot be parsed (%j) is refused with DomainValidationError',
    (domain) => {
      expect(() => resolveAuthorizationServer(domain)).toThrow(DomainValidationError);
    }
  );

  test.each(['httpbin.example.com', 'http.example.com'])(
    'a bare host starting with "http" (%s) is used as a host',
    (domain) => {
      const resolved = resolveAuthorizationServer(domain);
      expect(resolved.baseUrl).toBe(`https://${domain}`);
      expect(resolved.issuer.href).toBe(`https://${domain}/`);
    }
  );

  test.each(['example.com?x=1', 'example.com?', 'example.com#f', 'example.com#', 'user:pass@example.com'])(
    'a bare host with a query, a fragment or credentials (%j) is refused',
    (domain) => {
      expect(() => resolveAuthorizationServer(domain)).toThrow(DomainValidationError);
    }
  );

  test.each(['https://example.com?', 'https://example.com#'])('a URL with an empty query or fragment (%j) is refused', (domain) => {
    expect(() => resolveAuthorizationServer(domain)).toThrow(DomainValidationError);
  });

  test.each(['example.com', 'localhost:3000', '[::1]:3000', 'example.com/oauth2/default'])(
    'the bare host %j stays valid',
    (domain) => {
      expect(resolveAuthorizationServer(domain).baseUrl).toBe(`https://${domain}`);
    }
  );

  test.each([
    'https://myorg.okta.com/oauth2/default/.well-known/openid-configuration',
    'https://myorg.okta.com/.well-known/oauth-authorization-server',
    'myorg.okta.com/oauth2/default/.well-known/openid-configuration',
  ])('a /.well-known/ metadata URL (%s) is refused and points to the issuer', (domain) => {
    expect(() => resolveAuthorizationServer(domain)).toThrow(
      expect.objectContaining({ name: 'DomainValidationError', message: expect.stringContaining('must be the issuer') })
    );
  });

  test('a path issuer, including one ending in .well-known, is still accepted', () => {
    expect(resolveAuthorizationServer('https://myorg.okta.com/oauth2/default').issuer.href).toBe(
      'https://myorg.okta.com/oauth2/default'
    );
    expect(resolveAuthorizationServer('https://myorg.okta.com/oauth2/.well-known').issuer.href).toBe(
      'https://myorg.okta.com/oauth2/.well-known'
    );
  });

  test.each([
    [' tenant.auth0.com', 'https://tenant.auth0.com', 'tenant.auth0.com'],
    ['tenant.auth0.com \n', 'https://tenant.auth0.com', 'tenant.auth0.com'],
    [' https://tenant.auth0.com/ ', 'https://tenant.auth0.com', 'https://tenant.auth0.com/'],
  ])('domain %j is trimmed', (domain, baseUrl, cacheKey) => {
    const resolved = resolveAuthorizationServer(domain);
    expect(resolved.baseUrl).toBe(baseUrl);
    expect(resolved.cacheKey).toBe(cacheKey);
  });

  test('a padded http URL is still gated by allowInsecureRequests', () => {
    expect(() => resolveAuthorizationServer(' http://localhost:3000')).toThrow(
      expect.objectContaining({ message: 'domain uses http, which requires allowInsecureRequests.' })
    );
    expect(resolveAuthorizationServer(' http://localhost:3000 ', true).baseUrl).toBe('http://localhost:3000');
  });

  test.each([undefined, null, 42])('a domain that is not a string (%j) is refused with DomainValidationError', (domain) => {
    expect(() => resolveAuthorizationServer(domain as unknown as string)).toThrow(DomainValidationError);
  });

  test('the error has a code and the ApiError shape', () => {
    const error = (() => {
      try {
        resolveAuthorizationServer('http://localhost:3000');
      } catch (e) {
        return e as DomainValidationError;
      }
    })();
    expect(error).toBeInstanceOf(DomainValidationError);
    expect(error!.cause).toBeUndefined();
  });

  test('the error has a code', () => {
    expect(() => resolveAuthorizationServer('http://localhost:3000')).toThrow(
      expect.objectContaining({ name: 'DomainValidationError', code: 'domain_validation_error' })
    );
  });
});

describe('AuthClient with an issuer URL', () => {
  test('http without allowInsecureRequests throws in the constructor, before any request', () => {
    expect(() => makeClient('http://localhost:3000')).toThrow(DomainValidationError);
  });

  test('a path issuer is discovered under its path and its issuer is accepted', async () => {
    const issuer = 'https://myorg.okta.test/oauth2/default';
    const requests = useAuthorizationServer(
      'https://myorg.okta.test',
      issuer,
      `${issuer}/.well-known/openid-configuration`
    );

    const { authorizationUrl } = await makeClient(issuer).buildAuthorizationUrl({
      authorizationParams: { redirect_uri: 'https://app.test/callback' },
    });

    expect(authorizationUrl.origin + authorizationUrl.pathname).toBe('https://myorg.okta.test/authorize');
    expect(requests).toEqual([`GET ${issuer}/.well-known/openid-configuration`]);
  });

  test('http://localhost with allowInsecureRequests works end to end', async () => {
    const origin = 'http://localhost:3000';
    const requests = useAuthorizationServer(origin, `${origin}/`, `${origin}/.well-known/openid-configuration`);
    const authClient = makeClient(origin, true);

    const { authorizationUrl } = await authClient.buildAuthorizationUrl({
      authorizationParams: { redirect_uri: 'http://localhost:4000/callback' },
    });
    const tokens = await authClient.getTokenByRefreshToken({ refreshToken: '<refresh_token>' });
    await authClient.revokeToken({ token: '<refresh_token>' });
    const logoutUrl = await authClient.buildLogoutUrl({ returnTo: 'http://localhost:4000' });
    await authClient.mfa.listAuthenticators({ mfaToken: '<mfa_token>' });

    expect(authorizationUrl.origin).toBe(origin);
    expect(tokens.accessToken).toBe('<access_token>');
    expect(logoutUrl.origin + logoutUrl.pathname).toBe(`${origin}/v2/logout`);
    expect(requests).toEqual([
      `GET ${origin}/.well-known/openid-configuration`,
      `POST ${origin}/oauth/token`,
      `POST ${origin}/oauth/revoke`,
      `GET ${origin}/mfa/authenticators`,
    ]);
  });

  test('the sub-clients and the password grant with auth0ForwardedFor use the http base URL', async () => {
    const origin = 'http://localhost:3001';
    const requests: string[] = [];
    const record = (request: Request) => requests.push(`${request.method} ${request.url}`);
    server.use(
      http.get(`${origin}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer: `${origin}/`,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/oauth/token`,
          jwks_uri: `${origin}/.well-known/jwks.json`,
        })
      ),
      http.post(`${origin}/passkey/challenge`, ({ request }) => {
        record(request);
        return HttpResponse.json({
          auth_session: '<auth_session>',
          authn_params_public_key: { challenge: '<challenge>', rpId: 'localhost' },
        });
      }),
      http.post(`${origin}/passwordless/start`, ({ request }) => {
        record(request);
        return HttpResponse.json({});
      }),
      http.post(`${origin}/dbconnections/signup`, ({ request }) => {
        record(request);
        return HttpResponse.json({ _id: '<user_id>', email: 'user@example.test', email_verified: false });
      }),
      http.post(`${origin}/anonymous/token`, ({ request }) => {
        record(request);
        return HttpResponse.json({ access_token: '<access_token>', expires_in: 60, session_token: '<session_token>' });
      }),
      http.post(`${origin}/oauth/token`, ({ request }) => {
        requests.push(`${request.method} ${request.url} ${request.headers.get('auth0-forwarded-for')}`);
        return HttpResponse.json({ access_token: '<access_token>', token_type: 'Bearer', expires_in: 60 });
      })
    );
    const authClient = makeClient(origin, true);

    await authClient.passkey.challenge();
    await authClient.passwordless.sendEmail({ email: 'user@example.test', send: 'code' });
    await authClient.database.signUp({ email: 'user@example.test', password: '<password>', connection: 'db' });
    await authClient.anonymous.createSession();
    await authClient.getTokenByPassword({ username: '<username>', password: '<password>', auth0ForwardedFor: '203.0.113.1' });

    expect(requests).toEqual([
      `POST ${origin}/passkey/challenge`,
      `POST ${origin}/passwordless/start`,
      `POST ${origin}/dbconnections/signup`,
      `POST ${origin}/anonymous/token`,
      `POST ${origin}/oauth/token 203.0.113.1`,
    ]);
  });
});

describe('discovery cache key', () => {
  afterEach(() => clearGlobalCaches());

  test.each([
    ['two path issuers on one host', 'https://myorg.okta.test/oauth2/a', 'https://myorg.okta.test/oauth2/b'],
    ['http and https on one host and port', 'http://localhost:3002', 'https://localhost:3002'],
  ])('%s do separate discoveries', async (_label, first, second) => {
    const discoveries: string[] = [];
    for (const issuer of [first, second]) {
      const { origin, pathname } = new URL(issuer);
      server.use(
        http.get(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`, ({ request }) => {
          discoveries.push(request.url);
          return HttpResponse.json({
            issuer: pathname === '/' ? `${origin}/` : issuer,
            authorization_endpoint: `${origin}/authorize`,
            token_endpoint: `${origin}/oauth/token`,
            jwks_uri: `${origin}/.well-known/jwks.json`,
          });
        })
      );
    }

    for (const domain of [first, second]) {
      const { authorizationUrl } = await makeClient(domain, true).buildAuthorizationUrl({
        authorizationParams: { redirect_uri: 'http://app.test/callback' },
      });
      expect(authorizationUrl.origin).toBe(new URL(domain).origin);
    }

    expect(discoveries).toEqual([
      `${first.replace(/\/$/, '')}/.well-known/openid-configuration`,
      `${second.replace(/\/$/, '')}/.well-known/openid-configuration`,
    ]);
  });
});

describe('verifyLogoutToken and an http jwks_uri', () => {
  afterEach(() => clearGlobalCaches());

  const logoutToken = (issuer: string) =>
    generateToken('<kid>', '<sub>', '<client_id>', issuer, undefined, undefined, {
      sid: '<sid>',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    });

  test.each([
    ['refused without allowInsecureRequests', 'https://jwks-http.test', false],
    ['allowed with allowInsecureRequests', 'http://jwks-http-ok.test', true],
  ])('it is %s', async (_label, origin, allowInsecureRequests) => {
    const issuer = `${origin}/`;
    const jwksUri = `http://${new URL(origin).host}/.well-known/jwks.json`;
    let jwksFetched = false;
    server.use(
      http.get(`${origin}/.well-known/openid-configuration`, () =>
        HttpResponse.json({
          issuer,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/oauth/token`,
          jwks_uri: jwksUri,
        })
      ),
      http.get(jwksUri, () => {
        jwksFetched = true;
        return HttpResponse.json({ keys: jwks });
      })
    );

    const result = makeClient(origin, allowInsecureRequests).verifyLogoutToken({
      logoutToken: await logoutToken(issuer),
    });

    if (allowInsecureRequests) {
      await expect(result).resolves.toMatchObject({ sid: '<sid>' });
      expect(jwksFetched).toBe(true);
    } else {
      await expect(result).rejects.toThrow(
        new VerifyLogoutTokenError('jwks_uri must use https, unless allowInsecureRequests is set.')
      );
      expect(jwksFetched).toBe(false);
    }
  });
});
