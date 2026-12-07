/**
 * MSW-mocked tests for sending a DPoP proof on the token exchange calls.
 *
 * Nothing inside ApiClient or AuthClient is stubbed. The token endpoint is served by MSW and
 * behaves like a DPoP-aware server: it reads the proof, can demand a nonce, and reports the
 * key the proof was signed with.
 */

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader } from 'jose';
import { ApiClient } from './api-client.js';
import { TokenExchangeError, TokenForConnectionError } from '@auth0/auth0-auth-js';
import type { CachedToken, TokenStore } from './token-store.js';
import { generateToken, jwks } from './test-utils/tokens.js';

const domain = 'dpop-exchange.auth0.local';
const tokenEndpoint = `https://${domain}/oauth/token`;
const downstreamAudience = 'https://downstream.api.example.com';
const NONCE = 'server-nonce-1';
const OBO_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

const server = setupServer(
  http.get(`https://${domain}/.well-known/openid-configuration`, () =>
    HttpResponse.json({
      issuer: `https://${domain}/`,
      jwks_uri: `https://${domain}/.well-known/jwks.json`,
      token_endpoint: tokenEndpoint,
      dpop_signing_alg_values_supported: ['ES256'],
    })
  ),
  http.get(`https://${domain}/.well-known/jwks.json`, () => HttpResponse.json({ keys: jwks }))
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const newKeyPair = () =>
  crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ]) as Promise<CryptoKeyPair>;

interface SeenProof {
  raw: string | null;
  jti?: string;
  htm?: string;
  htu?: string;
  iat?: number;
  nonce?: string;
  typ?: string;
  jkt?: string;
}

async function readProof(raw: string | null): Promise<SeenProof> {
  if (!raw) return { raw };
  const header = decodeProtectedHeader(raw);
  const claims = decodeJwt(raw) as Record<string, unknown>;
  return {
    raw,
    typ: header.typ,
    jkt: header.jwk ? await calculateJwkThumbprint(header.jwk) : undefined,
    jti: claims.jti as string,
    htm: claims.htm as string,
    htu: claims.htu as string,
    iat: claims.iat as number,
    nonce: claims.nonce as string | undefined,
  };
}

type Behavior = {
  tokenType?: string;
  /** Demand the nonce on the first proof (and on every proof when `nonceAlways`). */
  nonce?: boolean;
  nonceAlways?: boolean;
  /** Reject a proof whose jti was already seen. */
  rejectReplay?: boolean;
  /** Reject every proof as `invalid_dpop_proof`. */
  rejectProof?: string;
  /** Drop the connection on the request that carries the nonce. */
  dropAfterChallenge?: boolean;
  accessToken?: string;
};

function mockTokenEndpoint(behavior: Behavior = {}) {
  const proofs: SeenProof[] = [];
  const bodies: URLSearchParams[] = [];
  const seenJti = new Set<string>();
  server.use(
    http.post(tokenEndpoint, async ({ request }) => {
      bodies.push(new URLSearchParams(await request.text()));
      const proof = await readProof(request.headers.get('dpop'));
      proofs.push(proof);

      if (proof.raw && behavior.rejectProof) {
        return HttpResponse.json({ error: behavior.rejectProof, error_description: 'proof rejected' }, { status: 400 });
      }
      if (proof.raw && behavior.rejectReplay && proof.jti && seenJti.has(proof.jti)) {
        return HttpResponse.json({ error: 'invalid_dpop_proof', error_description: 'jti replayed' }, { status: 400 });
      }
      if (proof.jti) seenJti.add(proof.jti);

      if (proof.raw && (behavior.nonceAlways || (behavior.nonce && proof.nonce !== NONCE))) {
        return HttpResponse.json(
          { error: 'use_dpop_nonce', error_description: 'nonce required' },
          { status: 400, headers: { 'DPoP-Nonce': NONCE } }
        );
      }
      if (proof.raw && behavior.dropAfterChallenge && proof.nonce === NONCE) {
        return HttpResponse.error();
      }
      return HttpResponse.json({
        access_token: behavior.accessToken ?? 'exchanged-token',
        token_type: behavior.tokenType ?? (proof.raw ? 'DPoP' : 'Bearer'),
        expires_in: 3600,
        scope: 'read',
        issued_token_type: OBO_TYPE,
      });
    })
  );
  return { proofs, bodies };
}

function makeStore() {
  const map = new Map<string, CachedToken>();
  const store: TokenStore = {
    get: (key) => Promise.resolve(map.get(key)),
    set: (key, value) => {
      map.set(key, value);
      return Promise.resolve();
    },
    delete: (key) => {
      map.delete(key);
      return Promise.resolve();
    },
  };
  return { store, map };
}

describe('DPoP proof on the token exchange', () => {
  let apiClient: ApiClient;
  let keyPair: CryptoKeyPair;
  const obo = { audience: downstreamAudience, scope: 'read' };

  beforeEach(async () => {
    apiClient = new ApiClient({ domain, audience: '<audience>', clientId: 'cid', clientSecret: 'secret' });
    keyPair = await newKeyPair();
  });

  // DX-1
  test('getTokenOnBehalfOf sends a well formed proof for the token endpoint and returns the DPoP token', async () => {
    const { proofs } = mockTokenEndpoint();
    const before = Math.floor(Date.now() / 1000);

    const result = await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });

    expect(proofs).toHaveLength(1);
    const proof = proofs[0]!;
    expect(proof.typ).toBe('dpop+jwt');
    expect(proof.htm).toBe('POST');
    expect(proof.htu).toBe(tokenEndpoint);
    expect(proof.jti).toBeTruthy();
    expect(Math.abs(proof.iat! - before)).toBeLessThan(10);
    expect(result.tokenType).toBe('dpop');
    expect(result.accessToken).toBe('exchanged-token');
  });

  // DX-2
  test('without dpopKeyPair no DPoP header is sent and a bearer token is accepted', async () => {
    const { proofs } = mockTokenEndpoint();

    const result = await apiClient.getTokenOnBehalfOf('subject', obo);

    expect(proofs[0]!.raw).toBeNull();
    expect(result.tokenType).toBe('bearer');
  });

  // DX-3
  test('the proof is signed with the supplied key, and a different key yields a different thumbprint', async () => {
    const { proofs } = mockTokenEndpoint();
    const other = await newKeyPair();

    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: other });

    expect(proofs[0]!.jkt).toBe(proofs[1]!.jkt);
    expect(proofs[2]!.jkt).not.toBe(proofs[0]!.jkt);
  });

  // DX-4
  test('a use_dpop_nonce challenge is retried once with the server nonce', async () => {
    const { proofs } = mockTokenEndpoint({ nonce: true });

    const result = await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });

    expect(proofs).toHaveLength(2);
    expect(proofs[0]!.nonce).toBeUndefined();
    expect(proofs[1]!.nonce).toBe(NONCE);
    expect(proofs[1]!.jti).not.toBe(proofs[0]!.jti);
    expect(result.tokenType).toBe('dpop');
  });

  // DX-5
  test('a server that keeps demanding a nonce fails after a bounded number of retries', async () => {
    const { proofs } = mockTokenEndpoint({ nonceAlways: true });

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
      TokenExchangeError
    );
    // Bounded, not unbounded: the retry layers in AuthClient each retry once.
    expect(proofs.length).toBeGreaterThanOrEqual(2);
    expect(proofs.length).toBeLessThanOrEqual(4);
  });

  // DX-6
  test('a response without token_type DPoP is rejected when a key pair was supplied (fail closed)', async () => {
    mockTokenEndpoint({ tokenType: 'Bearer' });

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toThrow(
      /not bound to the key/
    );
    await expect(
      apiClient.getTokenByExchangeProfile('subject', {
        subjectTokenType: 'urn:acme:legacy-token',
        audience: downstreamAudience,
        dpopKeyPair: keyPair,
      })
    ).rejects.toBeInstanceOf(TokenExchangeError);
  });

  // DX-7
  test.each(['invalid_dpop_proof', 'invalid_token'])(
    'a server rejection (%s) surfaces as TokenExchangeError',
    async (code) => {
      mockTokenEndpoint({ rejectProof: code });

      await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
        TokenExchangeError
      );
    }
  );

  // DX-8
  test('every request gets a fresh jti, so a replay-rejecting server accepts sequential and concurrent exchanges', async () => {
    const { proofs } = mockTokenEndpoint({ rejectReplay: true });

    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    const results = await Promise.all(
      Array.from({ length: 8 }, () => apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair }))
    );

    expect(results.every((r) => r.tokenType === 'dpop')).toBe(true);
    expect(new Set(proofs.map((p) => p.jti)).size).toBe(proofs.length);
  });

  // DX-9
  test('concurrent exchanges with a nonce challenge each retry on their own', async () => {
    const { proofs } = mockTokenEndpoint({ nonce: true, rejectReplay: true });
    const other = await newKeyPair();

    const results = await Promise.all([
      apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair }),
      apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: other }),
      apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair }),
    ]);

    expect(results.map((r) => r.tokenType)).toEqual(['dpop', 'dpop', 'dpop']);
    expect(proofs.filter((p) => p.nonce === NONCE)).toHaveLength(3);
    expect(new Set(proofs.map((p) => p.jkt)).size).toBe(2);
  });

  // DX-10
  test('a network drop between the challenge and the retry rejects instead of hanging or returning a token', async () => {
    const { proofs } = mockTokenEndpoint({ nonce: true, dropAfterChallenge: true });

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
      TokenExchangeError
    );
    expect(proofs).toHaveLength(2);
  });

  // DX-11
  test('a call with dpopKeyPair neither reads nor writes the token cache, and a call without one still caches', async () => {
    const { store, map } = makeStore();
    const subject = await generateToken(domain, 'user-1', '<audience>', undefined, undefined, undefined, {
      client_id: 'subject-client',
    });
    const { proofs } = mockTokenEndpoint();

    await apiClient.getTokenOnBehalfOf(subject, { ...obo, dpopKeyPair: keyPair }, { store });
    await apiClient.getTokenOnBehalfOf(subject, { ...obo, dpopKeyPair: keyPair }, { store });
    expect(proofs).toHaveLength(2);
    expect(map.size).toBe(0);

    await apiClient.getTokenOnBehalfOf(subject, obo, { store });
    await apiClient.getTokenOnBehalfOf(subject, obo, { store });
    expect(proofs).toHaveLength(3);
    expect(map.size).toBe(1);
  });

  // DX-12
  test('getTokenByExchangeProfile sends the proof and the exchange parameters', async () => {
    const { proofs, bodies } = mockTokenEndpoint();

    const result = await apiClient.getTokenByExchangeProfile('legacy-token', {
      subjectTokenType: 'urn:acme:legacy-token',
      audience: downstreamAudience,
      dpopKeyPair: keyPair,
    });

    expect(proofs[0]!.htm).toBe('POST');
    expect(bodies[0]!.get('subject_token_type')).toBe('urn:acme:legacy-token');
    expect(bodies[0]!.has('dpopKeyPair')).toBe(false);
    expect(result.tokenType).toBe('dpop');
  });

  // DX-13
  test('getAccessTokenForConnection sends the proof, and rejects a Bearer response', async () => {
    const { proofs } = mockTokenEndpoint();
    await apiClient.getAccessTokenForConnection({
      connection: 'google-oauth2',
      accessToken: 'at',
      dpopKeyPair: keyPair,
    });
    expect(proofs[0]!.htu).toBe(tokenEndpoint);

    mockTokenEndpoint({ tokenType: 'Bearer' });
    await expect(
      apiClient.getAccessTokenForConnection({ connection: 'google-oauth2', accessToken: 'at', dpopKeyPair: keyPair })
    ).rejects.toBeInstanceOf(TokenForConnectionError);
  });
});
