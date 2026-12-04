import { expect, test } from 'vitest';
import { AuthClient, EMBEDDED_CAPABILITIES } from '../../dist/index.js';

// Runs inside workerd: proves PKCE generation and the S256 challenge work on the Workers runtime.
test('embedded.authorize() sends an S256 challenge of the verifier it returns, on Workers', async () => {
  let sentBody: Record<string, string> | undefined;

  const customFetch: typeof fetch = async (_input, init) => {
    sentBody = JSON.parse(init?.body as string);
    return new Response(
      JSON.stringify({
        error: 'insufficient_authorization',
        auth_session: 'session-1',
        next: [{ action: 'action:verify:password:v1' }],
      }),
      { status: 403, headers: { 'content-type': 'application/json' } }
    );
  };

  const authClient = new AuthClient({
    domain: 'example.auth0.com',
    clientId: 'client-id',
    clientSecret: 'client-secret',
    customFetch,
  });

  const step = await authClient.embedded.authorize({ connection: 'db', capabilities: EMBEDDED_CAPABILITIES });

  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(step.codeVerifier));
  const expectedChallenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  expect(step.codeVerifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
  expect(sentBody?.code_challenge).toBe(expectedChallenge);
  expect(sentBody?.code_challenge_method).toBe('S256');
  expect(step.next).toEqual([{ action: 'action:verify:password:v1' }]);
});
