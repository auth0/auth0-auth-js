import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { ApiClient } from './api-client.js';
import { AuthServerUnavailableError, InvalidConfigurationError, VerifyAccessTokenError } from './errors.js';
import type { ApiClientOptions } from './types.js';
import { generateToken, jwks } from './test-utils/tokens.js';

const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf-8')) as {
  name: string;
  version: string;
};

const domain = 'auth0.local';
const audience = '<audience>';
const discoveryUrl = `https://${domain}/.well-known/openid-configuration`;
const jwksUrl = `https://${domain}/.well-known/jwks.json`;
const tokenUrl = `https://${domain}/oauth/token`;

type Path = 'discovery' | 'jwks' | 'token';
type Captured = { path: Path; headers: Headers };

let captured: Captured[] = [];

const server = setupServer(
  http.get(discoveryUrl, ({ request }) => {
    captured.push({ path: 'discovery', headers: new Headers(request.headers) });
    return HttpResponse.json({ issuer: `https://${domain}/`, jwks_uri: jwksUrl, token_endpoint: tokenUrl });
  }),
  http.get(jwksUrl, ({ request }) => {
    captured.push({ path: 'jwks', headers: new Headers(request.headers) });
    return HttpResponse.json({ keys: jwks });
  }),
  http.post(tokenUrl, ({ request }) => {
    captured.push({ path: 'token', headers: new Headers(request.headers) });
    return HttpResponse.json({ access_token: 'm2m-token', expires_in: 3600, token_type: 'Bearer' });
  })
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  captured = [];
  vi.restoreAllMocks();
});
afterAll(() => server.close());

function decode(headerValue: string | null | undefined): unknown {
  if (headerValue === null || headerValue === undefined) return null;
  const bytes = Uint8Array.from(atob(headerValue), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

function newClient(extra: Partial<ApiClientOptions> = {}) {
  return new ApiClient({
    domain,
    audience,
    clientId: 'my-client-id',
    clientSecret: 'my-client-secret',
    ...extra,
  });
}

/** Drives all three request paths: discovery and JWKS (verify), discovery and token endpoint (client credentials). */
async function exerciseAllPaths(client: ApiClient) {
  await client.verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) });
  await client.getClientCredentialsToken({});
}

function headersByPath(path: Path): (string | null)[] {
  return captured.filter((c) => c.path === path).map((c) => c.headers.get('auth0-client'));
}

function expectAllPathsSeen() {
  for (const path of ['discovery', 'jwks', 'token'] as const) {
    expect(headersByPath(path).length, `no ${path} request captured`).toBeGreaterThan(0);
  }
}

describe('Auth0-Client header', () => {
  // T-1
  test('default: token, discovery and JWKS requests carry the SDK identity, with no env', async () => {
    await exerciseAllPaths(newClient());
    expectAllPathsSeen();
    for (const c of captured) {
      expect(decode(c.headers.get('auth0-client')), `${c.path} header`).toStrictEqual({
        name: '@auth0/auth0-api-js',
        version: pkg.version,
      });
    }
  });

  // T-2
  test('wrapper identity: all paths carry the wrapper name and version, with the core under env', async () => {
    await exerciseAllPaths(newClient({ telemetry: { name: '@auth0/ai-mcp', version: '1.2.3' } }));
    expectAllPathsSeen();
    for (const c of captured) {
      expect(decode(c.headers.get('auth0-client')), `${c.path} header`).toStrictEqual({
        name: '@auth0/ai-mcp',
        version: '1.2.3',
        env: { '@auth0/auth0-api-js': pkg.version },
      });
    }
  });

  // T-3
  test('disabled: no request carries Auth0-Client, including the token endpoint', async () => {
    await exerciseAllPaths(newClient({ telemetry: { enabled: false } }));
    expectAllPathsSeen();
    for (const c of captured) {
      expect(c.headers.has('auth0-client'), `${c.path} header`).toBe(false);
    }
  });

  // T-4
  test('one value for every path: the token endpoint does not send the auth0-auth-js identity', async () => {
    await exerciseAllPaths(newClient());
    expectAllPathsSeen();
    const values = new Set(captured.map((c) => c.headers.get('auth0-client')));
    expect(values.size).toBe(1);
    const token = headersByPath('token')[0];
    expect((decode(token) as { name: string }).name).not.toBe('@auth0/auth0-auth-js');
  });

  // T-5
  test('a caller customFetch is used on all paths and receives the header; library headers are preserved', async () => {
    const seen: { url: string; headers: Headers; method: string }[] = [];
    const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : input.toString();
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      new Headers(init?.headers).forEach((v, k) => headers.set(k, v));
      seen.push({ url, headers, method: init?.method ?? (input instanceof Request ? input.method : 'GET') });
      return fetch(input, init);
    });
    await exerciseAllPaths(newClient({ customFetch: customFetch as typeof fetch }));

    const urls = new Set(seen.map((s) => s.url));
    expect(urls.has(discoveryUrl)).toBe(true);
    expect(urls.has(jwksUrl)).toBe(true);
    expect(urls.has(tokenUrl)).toBe(true);
    for (const s of seen) {
      expect(decode(s.headers.get('auth0-client')), s.url).toStrictEqual({
        name: '@auth0/auth0-api-js',
        version: pkg.version,
      });
    }
    // The token request keeps its form content type and the discovery request its Accept header.
    const tokenCall = seen.find((s) => s.url === tokenUrl)!;
    expect(tokenCall.method).toBe('POST');
    expect(tokenCall.headers.get('content-type')).toMatch(/application\/x-www-form-urlencoded/);
    expect(seen.find((s) => s.url === discoveryUrl)!.headers.get('accept')).toMatch(/application\/json/);
    // And the wire request carries the same headers.
    expect(headersByPath('token')[0]).toBe(tokenCall.headers.get('auth0-client'));
  });

  test('a caller customFetch that never reads headers still works', async () => {
    const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
      fetch(input instanceof Request ? input.url : input.toString(), { method: init?.method, body: init?.body })
    );
    const client = newClient({ customFetch: customFetch as typeof fetch, telemetry: { name: 'w', version: '1' } });
    await expect(
      client.verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) })
    ).resolves.toBeDefined();
    expect(customFetch).toHaveBeenCalled();
  });

  test('disabled: a caller customFetch is called without an Auth0-Client header', async () => {
    const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
    await exerciseAllPaths(newClient({ customFetch: customFetch as typeof fetch, telemetry: { enabled: false } }));
    expect(customFetch).toHaveBeenCalled();
    for (const [input, init] of customFetch.mock.calls) {
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      new Headers(init?.headers).forEach((v, k) => headers.set(k, v));
      expect(headers.has('auth0-client')).toBe(false);
    }
  });

  test('a customFetch set on the options object after construction is picked up, with the header', async () => {
    const options: ApiClientOptions = { domain, audience };
    const client = new ApiClient(options);
    const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
    options.customFetch = customFetch as typeof fetch;
    await client.verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) });
    expect(customFetch).toHaveBeenCalled();
    expect(captured.every((c) => c.headers.has('auth0-client'))).toBe(true);
  });

  // T-10
  test('the caller options are not mutated and a later change to telemetry has no effect', async () => {
    const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
    const telemetry = { name: 'w', version: '1' };
    const options: ApiClientOptions = { domain, audience, customFetch: customFetch as typeof fetch, telemetry };
    const client = new ApiClient(options);
    telemetry.name = 'changed';
    await client.verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) });
    expect(options.customFetch).toBe(customFetch);
    expect(options.telemetry).toBe(telemetry);
    for (const c of captured) {
      expect((decode(c.headers.get('auth0-client')) as { name: string }).name).toBe('w');
    }
  });
});

// T-6
describe('telemetry option validation', () => {
  test.each([
    ['a string', 'x'],
    ['null', null],
    ['a non-boolean enabled', { enabled: 'no' }],
    ['an empty object', {}],
    ['a missing version', { name: 'a' }],
    ['a missing name', { version: '1' }],
    ['an empty name', { name: '', version: '1' }],
    ['a whitespace name', { name: ' ', version: '1' }],
    ['a non-string name', { name: 1, version: '1' }],
  ])('rejects %s', (_label, telemetry) => {
    const build = () => newClient({ telemetry: telemetry as ApiClientOptions['telemetry'] });
    expect(build).toThrow(InvalidConfigurationError);
    expect(build).toThrow(/^Invalid telemetry configuration/);
  });

  test('a non-ASCII wrapper name is accepted and sent as UTF-8', async () => {
    const client = newClient({ telemetry: { name: 'é-wrapper', version: '1' } });
    await client.verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) });
    expect((decode(headersByPath('discovery')[0]) as { name: string }).name).toBe('é-wrapper');
  });
});

// T-9: the 503 classification of S01 and the JWKS error masking hold with the telemetry wrapper in place.
describe('outage classification with telemetry', () => {
  const rows: [string, Partial<ApiClientOptions>][] = [
    ['default telemetry', {}],
    ['wrapper telemetry', { telemetry: { name: 'w', version: '1' } }],
    ['telemetry disabled', { telemetry: { enabled: false } }],
  ];

  for (const [label, extra] of rows) {
    test(`${label}: a thrown fetch on discovery is a 503`, async () => {
      const customFetch = vi.fn(async () => {
        throw new TypeError('fetch failed');
      });
      const client = newClient({ customFetch: customFetch as unknown as typeof fetch, ...extra });
      const err = await client
        .verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) })
        .catch((e: unknown) => e as AuthServerUnavailableError);
      expect(err).toBeInstanceOf(AuthServerUnavailableError);
      expect(err.statusCode).toBe(503);
    });

    test(`${label}: a thrown fetch on JWKS is a 503 and the message is masked`, async () => {
      const customFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : input.toString();
        if (url === jwksUrl) throw new TypeError('connect ECONNREFUSED 10.0.0.1:443');
        return fetch(input, init);
      });
      const client = newClient({ customFetch: customFetch as typeof fetch, ...extra });
      const err = await client
        .verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) })
        .catch((e: unknown) => e as AuthServerUnavailableError);
      expect(err).toBeInstanceOf(AuthServerUnavailableError);
      expect(err.statusCode).toBe(503);
      expect(err.message).toContain('JWKS request failed');
      expect(err.message).not.toContain('ECONNREFUSED');
    });

    test(`${label}: a JWKS 500 is a 503 and a JWKS 404 stays a 401, both masked`, async () => {
      server.use(http.get(jwksUrl, () => new HttpResponse('upstream detail', { status: 500 })));
      const first = await newClient(extra)
        .verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) })
        .catch((e: unknown) => e as VerifyAccessTokenError);
      expect(first).toBeInstanceOf(AuthServerUnavailableError);
      expect(first.message).toContain('JWKS request failed');
      expect(first.message).not.toContain('upstream detail');

      server.use(http.get(jwksUrl, () => new HttpResponse('upstream detail', { status: 404 })));
      const second = await newClient(extra)
        .verifyAccessToken({ accessToken: await generateToken(domain, 'user_123', audience) })
        .catch((e: unknown) => e as VerifyAccessTokenError);
      expect(second).toBeInstanceOf(VerifyAccessTokenError);
      expect(second).not.toBeInstanceOf(AuthServerUnavailableError);
      expect(second.statusCode).toBe(401);
      expect(second.message).toContain('JWKS request failed');
      expect(second.message).not.toContain('upstream detail');
    });
  }
});
