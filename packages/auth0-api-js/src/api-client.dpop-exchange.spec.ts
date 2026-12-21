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
import { DpopTokenNotBoundError, InvalidConfigurationError, VerifyAccessTokenError } from './index.js';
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
  /** Reject a proof as `invalid_request` (a Bearer subject token sent with a proof). */
  rejectProofAsInvalidRequest?: boolean;
  /** Leave `token_type` out of the response. */
  omitTokenType?: boolean;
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
      if (proof.raw && behavior.rejectProofAsInvalidRequest) {
        return HttpResponse.json(
          { error: 'invalid_request', error_description: 'DPoP JWK Thumbprint does not match the subject token' },
          { status: 400 }
        );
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
        ...(behavior.omitTokenType ? {} : { token_type: behavior.tokenType ?? (proof.raw ? 'DPoP' : 'Bearer') }),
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

  test('without dpopKeyPair no DPoP header is sent and a bearer token is accepted', async () => {
    const { proofs } = mockTokenEndpoint();

    const result = await apiClient.getTokenOnBehalfOf('subject', obo);

    expect(proofs[0]!.raw).toBeNull();
    expect(result.tokenType).toBe('bearer');
  });

  test('the proof is signed with the supplied key, and a different key yields a different thumbprint', async () => {
    const { proofs } = mockTokenEndpoint();
    const other = await newKeyPair();

    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });
    await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: other });

    expect(proofs[0]!.jkt).toBe(proofs[1]!.jkt);
    expect(proofs[2]!.jkt).not.toBe(proofs[0]!.jkt);
  });

  test('a use_dpop_nonce challenge is retried once with the server nonce', async () => {
    const { proofs } = mockTokenEndpoint({ nonce: true });

    const result = await apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair });

    expect(proofs).toHaveLength(2);
    expect(proofs[0]!.nonce).toBeUndefined();
    expect(proofs[1]!.nonce).toBe(NONCE);
    expect(proofs[1]!.jti).not.toBe(proofs[0]!.jti);
    expect(result.tokenType).toBe('dpop');
  });

  test('a server that keeps demanding a nonce fails after a bounded number of retries', async () => {
    const { proofs } = mockTokenEndpoint({ nonceAlways: true });

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
      TokenExchangeError
    );
    // The challenge and one retry, and nothing more.
    expect(proofs).toHaveLength(2);
  });

  test('a Bearer response is rejected with DpopTokenNotBoundError that names the token_type and the API setting', async () => {
    mockTokenEndpoint({ tokenType: 'Bearer' });

    const error = await apiClient
      .getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(DpopTokenNotBoundError);
    expect(error).toBeInstanceOf(TokenExchangeError);
    expect((error as DpopTokenNotBoundError).code).toBe('dpop_token_not_bound');
    expect((error as Error).message).toMatch(/token_type "bearer"/);
    expect((error as Error).message).toMatch(/proof_of_possession\.mechanism/);
    expect((error as Error).message).not.toMatch(/exchanged-token/);

    await expect(
      apiClient.getTokenByExchangeProfile('subject', {
        subjectTokenType: 'urn:acme:legacy-token',
        audience: downstreamAudience,
        dpopKeyPair: keyPair,
      })
    ).rejects.toBeInstanceOf(DpopTokenNotBoundError);
  });

  test('a response without token_type is rejected', async () => {
    mockTokenEndpoint({ omitTokenType: true });

    const error = await apiClient
      .getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })
      .catch((e: unknown) => e);

    // auth-js already refuses a token response without token_type.
    expect(error).toBeInstanceOf(TokenExchangeError);
    expect(error).not.toBeInstanceOf(DpopTokenNotBoundError);
  });

  test('a server rejection is not reported as DpopTokenNotBoundError', async () => {
    mockTokenEndpoint({ rejectProof: 'invalid_dpop_proof' });

    const error = await apiClient
      .getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TokenExchangeError);
    expect(error).not.toBeInstanceOf(DpopTokenNotBoundError);
    expect((error as TokenExchangeError).code).toBe('token_exchange_error');
  });

  test.each(['invalid_dpop_proof', 'invalid_token'])(
    'a server rejection (%s) surfaces as TokenExchangeError',
    async (code) => {
      mockTokenEndpoint({ rejectProof: code });

      await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
        TokenExchangeError
      );
    }
  );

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

  test('a network drop between the challenge and the retry rejects instead of hanging or returning a token', async () => {
    const { proofs } = mockTokenEndpoint({ nonce: true, dropAfterChallenge: true });

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: keyPair })).rejects.toBeInstanceOf(
      TokenExchangeError
    );
    expect(proofs).toHaveLength(2);
  });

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

  test('with a store and a key the subject token is still verified and an invalid one is rejected before any request', async () => {
    const { store, map } = makeStore();
    const { proofs } = mockTokenEndpoint();

    await expect(
      apiClient.getTokenOnBehalfOf('not-a-jwt', { ...obo, dpopKeyPair: keyPair }, { store })
    ).rejects.toBeInstanceOf(VerifyAccessTokenError);

    const now = Math.floor(Date.now() / 1000);
    const expired = await generateToken(domain, 'user-1', '<audience>', undefined, now - 7200, now - 3600);
    await expect(
      apiClient.getTokenOnBehalfOf(expired, { ...obo, dpopKeyPair: keyPair }, { store })
    ).rejects.toBeInstanceOf(VerifyAccessTokenError);

    expect(proofs).toHaveLength(0);
    expect(map.size).toBe(0);
  });

  test('the key pair is snapshotted when the call starts, so a later change to the options is ignored', async () => {
    const { store } = makeStore();
    const subject = await generateToken(domain, 'user-1', '<audience>', undefined, undefined, undefined, {
      client_id: 'subject-client',
    });
    const { proofs } = mockTokenEndpoint();
    const other = await newKeyPair();

    await apiClient.getTokenOnBehalfOf(subject, { ...obo, dpopKeyPair: keyPair }, { store });
    const options = { ...obo, dpopKeyPair: keyPair };
    const pending = apiClient.getTokenOnBehalfOf(subject, options, { store });
    options.dpopKeyPair = other;
    await pending;

    expect(proofs).toHaveLength(2);
    expect(proofs[1]!.jkt).toBe(proofs[0]!.jkt);
  });

  test.each([
    ['a P-384 key', async () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify'])],
    [
      'an RSA key',
      async () =>
        crypto.subtle.generateKey(
          { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
          false,
          ['sign', 'verify']
        ),
    ],
    ['an ECDH key', async () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])],
    ['an empty object', async () => ({}) as unknown],
  ])('%s is rejected with InvalidConfigurationError and no token request', async (_name, make) => {
    const { proofs } = mockTokenEndpoint();
    const bad = (await make()) as CryptoKeyPair;

    await expect(apiClient.getTokenOnBehalfOf('subject', { ...obo, dpopKeyPair: bad })).rejects.toBeInstanceOf(
      InvalidConfigurationError
    );
    await expect(
      apiClient.getTokenByExchangeProfile('subject', {
        subjectTokenType: 'urn:acme:legacy-token',
        audience: downstreamAudience,
        dpopKeyPair: bad,
      })
    ).rejects.toBeInstanceOf(InvalidConfigurationError);
    await expect(
      apiClient.getAccessTokenForConnection({ connection: 'google-oauth2', accessToken: 'at', dpopKeyPair: bad })
    ).rejects.toBeInstanceOf(InvalidConfigurationError);
    expect(proofs).toHaveLength(0);
  });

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

  test('getAccessTokenForConnection sends the proof and returns a Bearer provider token as is', async () => {
    const { proofs } = mockTokenEndpoint({ tokenType: 'Bearer', accessToken: 'provider-token' });

    const result = await apiClient.getAccessTokenForConnection({
      connection: 'google-oauth2',
      accessToken: 'at',
      dpopKeyPair: keyPair,
    });

    expect(proofs[0]!.htu).toBe(tokenEndpoint);
    expect(result.accessToken).toBe('provider-token');
  });

  test('getAccessTokenForConnection surfaces the rejection of a Bearer subject token sent with a proof', async () => {
    mockTokenEndpoint({ rejectProofAsInvalidRequest: true });

    const error = await apiClient
      .getAccessTokenForConnection({ connection: 'google-oauth2', accessToken: 'bearer-at', dpopKeyPair: keyPair })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TokenForConnectionError);
    expect((error as Error).message).toMatch(/DPoP JWK Thumbprint does not match/);
    expect((error as TokenForConnectionError).cause?.error).toBe('invalid_request');
  });
});
