import { afterEach, expect, test, vi } from 'vitest';
import { ApiClient } from '../dist/index.js';
import { generateToken, jwks } from './test-utils/tokens.js';

// T-8 and T-12: the built package sends the header on Workers, and constructing and
// verifying works with no `process` global.

const domain = 'auth0.local';
const audience = '<audience>';
const discoveryUrl = `https://${domain}/.well-known/openid-configuration`;
const jwksUrl = `https://${domain}/.well-known/jwks.json`;

function decode(headerValue: string | null): unknown {
  if (headerValue === null) return null;
  const bytes = Uint8Array.from(atob(headerValue), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

test('ApiClient sends Auth0-Client on discovery and JWKS without a process global', async () => {
  const seen: Record<string, string | null> = {};
  const customFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : input.toString();
    seen[url] = new Headers(init?.headers).get('auth0-client');
    const body = url === discoveryUrl ? { issuer: `https://${domain}/`, jwks_uri: jwksUrl } : { keys: jwks };
    return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
  };
  const accessToken = await generateToken(domain, 'user_123', audience);

  vi.stubGlobal('process', undefined);
  const client = new ApiClient({
    domain,
    audience,
    customFetch,
    telemetry: { name: 'é-wrapper', version: '1.0.0' },
  });
  const claims = await client.verifyAccessToken({ accessToken });
  vi.unstubAllGlobals();

  expect(claims.sub).toBe('user_123');
  for (const url of [discoveryUrl, jwksUrl]) {
    const decoded = decode(seen[url] ?? null) as { name: string; version: string; env: Record<string, string> };
    expect(decoded.name).toBe('é-wrapper');
    expect(decoded.version).toBe('1.0.0');
    expect(Object.keys(decoded.env)).toEqual(['@auth0/auth0-api-js']);
  }
});
