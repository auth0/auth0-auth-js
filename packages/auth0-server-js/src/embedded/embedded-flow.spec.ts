import { describe, expect, test, vi } from 'vitest';
import { EmbeddedAuthorizeError } from '@auth0/auth0-auth-js';
import type { NextAction } from '@auth0/auth0-auth-js';
import { EmbeddedFlowStore } from './embedded-flow.js';
import type { EmbeddedFlow } from './embedded-flow.js';
import { CookieTransactionStore } from '../store/cookie-transaction-store.js';
import type { CookieHandler, CookieSerializeOptions } from '../store/cookie-handler.js';
import type { TransactionData, TransactionStore } from '../types.js';
import { InvalidConfigurationError } from '../errors.js';
import { decrypt } from '../test-utils/encryption.js';
import { encrypt } from '../test-utils/encryption.js';

const secret = 'test-secret-that-is-at-least-32-chars';
const identifier = '__a0_embedded_tx';

interface Browser {
  cookies: Map<string, { value: string; options?: CookieSerializeOptions }>;
}

class BrowserCookieHandler implements CookieHandler<Browser> {
  setCookie(name: string, value: string, options?: CookieSerializeOptions, storeOptions?: Browser): void {
    storeOptions!.cookies.set(name, { value, options });
  }

  getCookie(name: string, storeOptions?: Browser): string | undefined {
    return storeOptions!.cookies.get(name)?.value;
  }

  getCookies(storeOptions?: Browser): Record<string, string> {
    return Object.fromEntries([...storeOptions!.cookies].map(([name, cookie]) => [name, cookie.value]));
  }

  deleteCookie(name: string, storeOptions?: Browser): void {
    storeOptions!.cookies.delete(name);
  }
}

const newBrowser = (): Browser => ({ cookies: new Map() });

const makeStore = (overrides: { identifier?: string } = {}) =>
  new EmbeddedFlowStore<Browser>({
    store: new CookieTransactionStore<Browser>({ secret }, new BrowserCookieHandler()),
    identifier: { option: 'embeddedTransactionIdentifier', identifier: overrides.identifier ?? identifier },
    otherIdentifiers: [
      { option: 'transactionIdentifier', identifier: '__a0_tx' },
      { option: 'stateIdentifier', identifier: '__a0_session' },
    ],
  });

/** What Auth0 sends: base64url text. Never repeats, so nothing about the test depends on compression. */
const authSessionOf = (length: number) => {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let state = 12345;
  let out = '';
  while (out.length < length) {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    out += alphabet[state % alphabet.length];
  }
  return out;
};

const nextOf = (count: number): NextAction[] =>
  Array.from({ length: count }, (_, index) => ({
    action: 'action:challenge:email:v1' as const,
    index,
    identifier: `u${index}***@example.com`,
  }));

const flowOf = (authSessionLength: number, overrides: Partial<EmbeddedFlow> = {}): EmbeddedFlow => ({
  authSession: authSessionOf(authSessionLength),
  next: nextOf(2),
  domain: 'tenant.auth0.local',
  codeVerifier: 'v'.repeat(43),
  expiresAt: Math.floor(Date.now() / 1000) + 900,
  ...overrides,
});

const entryNames = (browser: Browser) => [...browser.cookies.keys()].sort();

describe('EmbeddedFlowStore', () => {
  describe('storing and reading', () => {
    test.each([100, 1500, 4000, 4800, 6000])('round-trips an auth_session of %i characters', async (length) => {
      const store = makeStore();
      const browser = newBrowser();
      const flow = flowOf(length, { audience: 'https://api.example.com' });

      const parts = await store.write(flow, browser);
      const read = await store.read(browser);

      expect(read).toEqual({ ...flow, parts });
      expect(entryNames(browser)).toHaveLength(parts);
    });

    test('keeps a short flow in one entry, under the identifier itself', async () => {
      const store = makeStore();
      const browser = newBrowser();

      expect(await store.write(flowOf(100), browser)).toBe(1);

      expect(entryNames(browser)).toEqual([identifier]);
    });

    test('splits a larger flow over entries named identifier, identifier.1, identifier.2', async () => {
      const store = makeStore();
      const browser = newBrowser();

      expect(await store.write(flowOf(4800), browser)).toBe(3);

      expect(entryNames(browser)).toEqual([identifier, `${identifier}.1`, `${identifier}.2`]);
    });

    test.each([
      [4000, 6],
      [4800, 10],
      [6000, 12],
      [12000, 2],
    ])('every cookie fits the 4096 bytes a browser keeps (auth_session of %i, %i actions)', async (length, actions) => {
      const store = makeStore();
      const browser = newBrowser();

      await store.write(flowOf(length, { next: nextOf(actions), audience: 'https://api.example.com/v1/' }), browser);

      for (const [name, cookie] of browser.cookies) {
        expect(name.length + cookie.value.length, name).toBeLessThanOrEqual(3800);
      }
    });

    test('gives every cookie the same options, and a lifetime of at most 15 minutes', async () => {
      const store = makeStore();
      const browser = newBrowser();
      const flow = flowOf(4800);

      await store.write(flow, browser);

      for (const cookie of browser.cookies.values()) {
        expect(cookie.options).toMatchObject({ httpOnly: true, sameSite: 'lax', path: '/' });
        expect(cookie.options!.maxAge).toBeGreaterThan(0);
        expect(cookie.options!.maxAge).toBeLessThanOrEqual(900);
      }
    });

    test('leaves the audience out when there is none', async () => {
      const store = makeStore();
      const browser = newBrowser();

      await store.write(flowOf(4800), browser);

      expect(await store.read(browser)).not.toHaveProperty('audience');
      const head = await decrypt<Record<string, unknown>>(browser.cookies.get(identifier)!.value, secret, identifier);
      expect(head).not.toHaveProperty('audience');
    });

    test('keeps the auth_session and the verifier out of every entry as plain text', async () => {
      const store = makeStore();
      const browser = newBrowser();
      const flow = flowOf(4800);

      await store.write(flow, browser);

      for (const cookie of browser.cookies.values()) {
        expect(cookie.value).not.toContain(flow.authSession.slice(0, 40));
        expect(cookie.value).not.toContain(flow.codeVerifier);
      }
    });

    test('returns undefined when there is no flow', async () => {
      expect(await makeStore().read(newBrowser())).toBeUndefined();
    });

    test('returns undefined once the flow has expired, and deletes its first entry', async () => {
      const store = makeStore();
      const browser = newBrowser();
      await store.write(flowOf(4800, { expiresAt: Math.floor(Date.now() / 1000) - 1 }), browser);

      expect(await store.read(browser)).toBeUndefined();
      // The other entries are not found without the first one. They go with their own expiry.
      expect(entryNames(browser)).toEqual([`${identifier}.1`, `${identifier}.2`]);
    });
  });

  describe('replacing a flow', () => {
    test('a shorter flow deletes the entries of the longer one it replaces, and reads the first entry to find them', async () => {
      const store = makeStore();
      const browser = newBrowser();
      await store.write(flowOf(6000), browser);
      expect(entryNames(browser)).toHaveLength(4);

      const parts = await store.write(flowOf(100, { codeVerifier: 'w'.repeat(43) }), browser);

      expect(parts).toBe(1);
      expect(entryNames(browser)).toEqual([identifier]);
      expect((await store.read(browser))!.codeVerifier).toBe('w'.repeat(43));
    });

    test('uses the part count the caller has read, without reading again', async () => {
      const handler = new BrowserCookieHandler();
      const getCookie = vi.spyOn(handler, 'getCookie');
      const store = new EmbeddedFlowStore<Browser>({
        store: new CookieTransactionStore<Browser>({ secret }, handler),
        identifier: { option: 'embeddedTransactionIdentifier', identifier },
        otherIdentifiers: [],
      });
      const browser = newBrowser();
      await store.write(flowOf(6000), browser);
      getCookie.mockClear();

      await store.write(flowOf(100), browser, 4);

      expect(getCookie).not.toHaveBeenCalled();
      expect(entryNames(browser)).toEqual([identifier]);
    });

    test('a longer flow replaces a shorter one', async () => {
      const store = makeStore();
      const browser = newBrowser();
      await store.write(flowOf(100), browser);

      expect(await store.write(flowOf(6000), browser)).toBe(4);
      expect((await store.read(browser))!.authSession).toHaveLength(6000);
    });

    test('a write with the same shape keeps the number of entries', async () => {
      const store = makeStore();
      const browser = newBrowser();
      const first = await store.write(flowOf(4800), browser);

      expect(await store.write(flowOf(4800, { codeVerifier: 'x'.repeat(43) }), browser, first)).toBe(first);
      expect(entryNames(browser)).toHaveLength(first);
    });
  });

  describe('a flow that is not complete or not readable', () => {
    const setup = async () => {
      const store = makeStore();
      const browser = newBrowser();
      const flow = flowOf(4800);
      const parts = await store.write(flow, browser);
      return { store, browser, flow, parts };
    };

    test('is treated as no flow when an entry is missing, and every entry is deleted', async () => {
      const { store, browser } = await setup();
      browser.cookies.delete(`${identifier}.1`);

      expect(await store.read(browser)).toBeUndefined();
      expect(entryNames(browser)).toEqual([]);
    });

    test('is treated as no flow when an entry belongs to another flow', async () => {
      const { store, browser } = await setup();
      const other = newBrowser();
      await store.write(flowOf(4800), other);
      browser.cookies.set(`${identifier}.1`, other.cookies.get(`${identifier}.1`)!);

      expect(await store.read(browser)).toBeUndefined();
      expect(entryNames(browser)).toEqual([]);
    });

    test('is treated as no flow when an entry is moved to another position', async () => {
      const { store, browser } = await setup();
      browser.cookies.set(`${identifier}.1`, browser.cookies.get(`${identifier}.2`)!);

      expect(await store.read(browser)).toBeUndefined();
    });

    test('is treated as no flow when an entry was encrypted with another secret', async () => {
      const { store, browser } = await setup();
      const other = new EmbeddedFlowStore<Browser>({
        store: new CookieTransactionStore<Browser>({ secret: 'another-secret-that-is-at-least-32-chars' }, new BrowserCookieHandler()),
        identifier: { option: 'embeddedTransactionIdentifier', identifier },
        otherIdentifiers: [],
      });

      expect(await other.read(browser)).toBeUndefined();
      // Not deleted: the entries may belong to a deployment that still has the old secret.
      expect(await store.read(browser)).toBeDefined();
    });

    test.each([
      ['an auth_session shorter than it should be', { authSessionLength: 99999 }],
      ['a next list that is not JSON', { data: 'not json at all' }],
    ])('is treated as no flow with %s', async (_name, change) => {
      const store = makeStore();
      const browser = newBrowser();
      const head = {
        flowId: 'flow-1',
        domain: 'tenant.auth0.local',
        codeVerifier: 'v'.repeat(43),
        expiresAt: Math.floor(Date.now() / 1000) + 900,
        authSessionLength: 3,
        parts: 1,
        data: 'abc[]',
        ...change,
      };
      browser.cookies.set(identifier, { value: await encrypt(head, secret, identifier, head.expiresAt) });

      expect(await store.read(browser)).toBeUndefined();
      expect(entryNames(browser)).toEqual([]);
    });

    test.each([
      ['a next list that is not an array', '{}'],
      ['a next list with something that is not an action', '[{"action":"a"},3]'],
      ['a next list with an item without an action', '[{"index":1}]'],
    ])('is treated as no flow with %s', async (_name, json) => {
      const store = makeStore();
      const browser = newBrowser();
      const head = {
        flowId: 'flow-1',
        domain: 'tenant.auth0.local',
        codeVerifier: 'v'.repeat(43),
        expiresAt: Math.floor(Date.now() / 1000) + 900,
        authSessionLength: 3,
        parts: 1,
        data: `abc${json}`,
      };
      browser.cookies.set(identifier, { value: await encrypt(head, secret, identifier, head.expiresAt) });

      expect(await store.read(browser)).toBeUndefined();
    });

    test.each([
      ['no flowId', { flowId: undefined }],
      ['no domain', { domain: '' }],
      ['no code verifier', { codeVerifier: undefined }],
      ['an audience that is not a string', { audience: 5 }],
      ['no expiry', { expiresAt: undefined }],
      ['no auth_session length', { authSessionLength: undefined }],
      ['an auth_session length of zero', { authSessionLength: 0 }],
      ['a part count of zero', { parts: 0 }],
      ['more parts than the SDK writes', { parts: 9 }],
      ['no data', { data: undefined }],
    ])('is treated as no flow with %s in the first entry', async (_name, change) => {
      const store = makeStore();
      const browser = newBrowser();
      const head = {
        flowId: 'flow-1',
        domain: 'tenant.auth0.local',
        codeVerifier: 'v'.repeat(43),
        expiresAt: Math.floor(Date.now() / 1000) + 900,
        authSessionLength: 3,
        parts: 1,
        data: 'abc[]',
        ...change,
      };
      browser.cookies.set(identifier, { value: await encrypt(head, secret, identifier, Math.floor(Date.now() / 1000) + 900) });

      expect(await store.read(browser)).toBeUndefined();
      expect(entryNames(browser)).toEqual([]);
    });

    test('is treated as no flow when the first entry claims more entries than the SDK writes', async () => {
      const store = makeStore();
      const browser = newBrowser();
      await store.write(flowOf(15498, { next: [] }), browser);
      const head = await decrypt<Record<string, unknown>>(browser.cookies.get(identifier)!.value, secret, identifier);
      browser.cookies.set(identifier, {
        value: await encrypt({ ...head, parts: 9 }, secret, identifier, head.expiresAt as number),
      });

      expect(await store.read(browser)).toBeUndefined();
    });

    test.each([
      ['no flowId', { flowId: undefined }],
      ['no expiry', { expiresAt: undefined }],
      ['no data', { data: undefined }],
    ])('is treated as no flow with %s in a later entry', async (_name, change) => {
      const { store, browser } = await setup();
      const part = {
        flowId: 'flow-1',
        expiresAt: Math.floor(Date.now() / 1000) + 900,
        data: 'x',
        ...change,
      };
      browser.cookies.set(`${identifier}.1`, {
        value: await encrypt(part, secret, `${identifier}.1`, Math.floor(Date.now() / 1000) + 900),
      });

      expect(await store.read(browser)).toBeUndefined();
    });
  });

  describe('too large', () => {
    test('refuses an auth_session that does not fit the entries the SDK writes, and stores nothing', async () => {
      const store = makeStore();
      const browser = newBrowser();

      const error = await store.write(flowOf(20000), browser).catch((e) => e);

      expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
      expect(error).toMatchObject({ error: 'invalid_response', isRetryable: false });
      expect(error.message).not.toContain('AAAA');
      expect(entryNames(browser)).toEqual([]);
    });

    test('stores an auth_session of 12000 characters in 7 entries', async () => {
      const store = makeStore();
      const browser = newBrowser();

      expect(await store.write(flowOf(12000, { next: [] }), browser)).toBe(7);
      expect((await store.read(browser))!.authSession).toHaveLength(12000);
    });

    // The first entry takes 1500 characters and each of the other seven takes 2000: 15500 in all. With
    // `next: []` the serialized `next` is 2 characters.
    test('stores the largest flow that fits the 8 entries, and refuses one character more', async () => {
      const store = makeStore();
      const browser = newBrowser();

      expect(await store.write(flowOf(15498, { next: [] }), browser)).toBe(8);
      expect((await store.read(browser))!.authSession).toHaveLength(15498);

      const other = newBrowser();
      await expect(store.write(flowOf(15499, { next: [] }), other)).rejects.toMatchObject({ error: 'invalid_response' });
      expect(entryNames(other)).toEqual([]);
    });
  });

  describe('clearing', () => {
    test('deletes every entry of the flow', async () => {
      const store = makeStore();
      const browser = newBrowser();
      const parts = await store.write(flowOf(6000), browser);

      await store.clear(parts, browser);

      expect(entryNames(browser)).toEqual([]);
      expect(await store.read(browser)).toBeUndefined();
    });

    test('leaves other cookies alone', async () => {
      const store = makeStore();
      const browser = newBrowser();
      browser.cookies.set('__a0_session.0', { value: 'session' });
      browser.cookies.set('__a0_tx', { value: 'transaction' });
      browser.cookies.set('__a0_embedded_txx', { value: 'not ours' });
      const parts = await store.write(flowOf(6000), browser);

      await store.clear(parts, browser);

      expect(entryNames(browser)).toEqual(['__a0_embedded_txx', '__a0_session.0', '__a0_tx']);
    });
  });

  describe('a store shared between requests', () => {
    /**
     * A Transaction Store that keeps entries in a map shared by every request, as a database or a cache does.
     * It records the order of its writes and deletes.
     */
    class MemoryStore implements TransactionStore<void> {
      readonly entries = new Map<string, TransactionData>();
      readonly log: string[] = [];
      /** Runs once, after the next `get` of this identifier has answered. */
      afterGet?: { identifier: string; run: () => Promise<void> };

      async set(identifier: string, state: TransactionData): Promise<void> {
        this.log.push(`set ${identifier}`);
        this.entries.set(identifier, structuredClone(state));
      }

      async get(identifier: string): Promise<TransactionData | undefined> {
        const found = this.entries.get(identifier);
        const hook = this.afterGet;

        if (hook?.identifier === identifier) {
          this.afterGet = undefined;
          await hook.run();
        }

        return found && structuredClone(found);
      }

      async delete(identifier: string): Promise<void> {
        this.log.push(`delete ${identifier}`);
        this.entries.delete(identifier);
      }
    }

    const makeShared = (store = new MemoryStore()) => ({
      store,
      flows: new EmbeddedFlowStore<void>({
        store,
        identifier: { option: 'embeddedTransactionIdentifier', identifier },
        otherIdentifiers: [],
      }),
    });

    test('writes the other entries first and the first entry last, and deletes the first entry first', async () => {
      const { store, flows } = makeShared();

      const parts = await flows.write(flowOf(4800));
      expect(store.log).toEqual([`set ${identifier}.1`, `set ${identifier}.2`, `set ${identifier}`]);

      store.log.length = 0;
      await flows.clear(parts);
      expect(store.log).toEqual([`delete ${identifier}`, `delete ${identifier}.1`, `delete ${identifier}.2`]);
      expect(store.entries.size).toBe(0);
    });

    test('a reader that finds the old first entry beside new entries treats it as no flow', async () => {
      const { store, flows } = makeShared();
      const firstFlow = flowOf(4800);
      await flows.write(firstFlow);
      const oldHead = structuredClone(store.entries.get(identifier)!);

      // A second write got as far as the other entries, and has not written the first entry yet.
      await flows.write(flowOf(4800, { codeVerifier: 'w'.repeat(43) }));
      store.entries.set(identifier, oldHead);

      expect(await flows.read()).toBeUndefined();
    });

    test('deletes a broken flow it read, when it is still the one in the store', async () => {
      const { store, flows } = makeShared();
      await flows.write(flowOf(4800));
      store.entries.delete(`${identifier}.1`);

      expect(await flows.read()).toBeUndefined();
      expect([...store.entries.keys()]).toEqual([]);
    });

    test('keeps the flow another request wrote while it read a broken one', async () => {
      const { store, flows } = makeShared();
      await flows.write(flowOf(4800));
      store.entries.delete(`${identifier}.1`);
      const replacement = flowOf(100, { codeVerifier: 'n'.repeat(43) });
      // The other request replaces the flow right after this one read the first entry.
      store.afterGet = { identifier, run: async () => void (await flows.write(replacement)) };

      expect(await flows.read()).toBeUndefined();

      expect(await flows.read()).toMatchObject({ codeVerifier: 'n'.repeat(43), parts: 1 });
    });
  });

  describe('identifier', () => {
    test.each([
      ['a prefix of the transaction identifier', '__a0'],
      ['the transaction identifier itself', '__a0_tx'],
      ['a prefix of the session identifier', '__a0_sess'],
      ['starting with the session identifier', '__a0_session_embedded'],
    ])('refuses %s', async (_name, id) => {
      const store = makeStore({ identifier: id });

      expect(() => store.assertPrefixFree()).toThrow(InvalidConfigurationError);
      await expect(store.read(newBrowser())).rejects.toThrow(InvalidConfigurationError);
      await expect(store.write(flowOf(100), newBrowser())).rejects.toThrow(InvalidConfigurationError);
    });

    test('accepts the default', () => {
      expect(() => makeStore().assertPrefixFree()).not.toThrow();
    });
  });
});
