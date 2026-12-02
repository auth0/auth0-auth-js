import { expect, test } from 'vitest';
import { AbstractStateStore, CookieTransactionStore, MissingTransactionError, ServerClient } from '../../dist/index.js';
import type { CookieHandler, CookieSerializeOptions, LogoutTokenClaims, StateData } from '../../dist/index.js';
import { generateToken } from '../test-utils/tokens.js';

const domain = 'auth0.local';
const clientId = 'client-id';
const secret = 'secret-that-is-at-least-32-characters';

type Browser = Map<string, { value: string; options?: CookieSerializeOptions }>;

class BrowserCookieHandler implements CookieHandler<Browser> {
  setCookie(name: string, value: string, options?: CookieSerializeOptions, browser?: Browser): void {
    browser!.set(name, { value, options });
  }

  getCookie(name: string, browser?: Browser): string | undefined {
    return browser!.get(name)?.value;
  }

  getCookies(browser?: Browser): Record<string, string> {
    return Object.fromEntries([...browser!].map(([name, cookie]) => [name, cookie.value]));
  }

  deleteCookie(name: string, browser?: Browser): void {
    browser!.delete(name);
  }
}

class TestStateStore extends AbstractStateStore<Browser> {
  readonly #data = new Map<string, StateData>();

  async set(identifier: string, value: StateData): Promise<void> {
    this.#data.set(identifier, value);
  }

  async get(identifier: string): Promise<StateData | undefined> {
    return this.#data.get(identifier);
  }

  async delete(identifier: string): Promise<void> {
    this.#data.delete(identifier);
  }

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  async deleteByLogoutToken(_claims: LogoutTokenClaims): Promise<void> {}
}

test('embedded.authorize and the steps keep the flow in the transaction cookies, then write the session', async () => {
  const idToken = await generateToken(domain, 'sub_123', clientId);
  const authorizeRequests: Record<string, unknown>[] = [];
  const tokenRequests: Record<string, string>[] = [];
  // A realistic auth_session: too large for one cookie, so the flow takes several.
  const authSession = (n: number) => String(n) + 'A'.repeat(4500);

  const customFetch: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));

    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        return Response.json({
          issuer: `https://${domain}/`,
          authorization_endpoint: `https://${domain}/authorize`,
          token_endpoint: `https://${domain}/oauth/token`,
          jwks_uri: `https://${domain}/.well-known/jwks.json`,
        });
      case '/e/authorize': {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        authorizeRequests.push(body);
        if (body.action === 'action:verify:password:v1') {
          return Response.json({ authorization_code: 'code-123' });
        }
        return Response.json(
          {
            error: 'insufficient_authorization',
            auth_session: authSession(authorizeRequests.length),
            next: [{ action: 'action:verify:password:v1' }],
          },
          { status: 403 }
        );
      }
      case '/oauth/token':
        tokenRequests.push(Object.fromEntries(new URLSearchParams(String(init?.body))));
        return Response.json({ access_token: 'at', id_token: idToken, token_type: 'Bearer', expires_in: 60 });
      default:
        return new Response('not found', { status: 404 });
    }
  };

  const serverClient = new ServerClient<Browser>({
    domain,
    clientId,
    clientSecret: 'client-secret',
    customFetch,
    stateStore: new TestStateStore({ secret }),
    transactionStore: new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler()),
  });
  const browser: Browser = new Map();

  await expect(serverClient.embedded.verifyPassword({ password: 'x' }, browser)).rejects.toBeInstanceOf(
    MissingTransactionError
  );

  const started = await serverClient.embedded.authorize({ connection: 'db' }, browser);

  expect(started).toEqual({ status: 'next', next: [{ action: 'action:verify:password:v1' }] });
  expect([...browser.keys()].sort()).toEqual(['__a0_embedded_tx', '__a0_embedded_tx.1', '__a0_embedded_tx.2']);
  expect(await serverClient.embedded.getNext(browser)).toEqual([{ action: 'action:verify:password:v1' }]);

  const result = await serverClient.embedded.verifyPassword({ password: 'correct horse' }, browser);

  expect(result).toEqual({ status: 'authenticated' });
  expect(authorizeRequests[1]).toMatchObject({ auth_session: authSession(1), password: 'correct horse' });
  expect(tokenRequests).toHaveLength(1);
  expect(tokenRequests[0]).toMatchObject({ grant_type: 'authorization_code', code: 'code-123' });
  expect(tokenRequests[0]!.code_verifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
  expect(browser.size).toBe(0);
  expect((await serverClient.getUser(browser))?.sub).toBe('sub_123');
});
