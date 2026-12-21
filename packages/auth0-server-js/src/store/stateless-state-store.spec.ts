import { expect, test, vi } from 'vitest';
import { StatelessStateStore } from './stateless-state-store.js';
import { decrypt, encrypt } from './../test-utils/encryption.js';
import { CookieHandler, CookieSerializeOptions } from './cookie-handler.js';
import type { StateData } from '../types.js';
import {
  ReadAfterWriteCookieHandler,
  browserJarAfter,
  newRequest,
} from '../test-utils/read-after-write-cookie-handler.js';

export interface StoreOptions {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  request: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  reply: any;
}

export class TestCookieHandler implements CookieHandler<StoreOptions> {
  setCookie(name: string, value: string, options?: CookieSerializeOptions, storeOptions?: StoreOptions): void {
    if (!storeOptions) {
      throw new Error('StoreOptions not provided');
    }

    storeOptions.reply.setCookie(name, value, options || {});
  }

  getCookie(name: string, storeOptions?: StoreOptions): string | undefined {
    if (!storeOptions) {
      throw new Error('StoreOptions not provided');
    }

    return storeOptions.request.cookies?.[name];
  }

  getCookies(storeOptions?: StoreOptions): Record<string, string> {
    if (!storeOptions) {
      throw new Error('StoreOptions not provided');
    }

    return storeOptions.request.cookies as Record<string, string>;
  }

  deleteCookie(name: string, storeOptions?: StoreOptions): void {
    if (!storeOptions) {
      throw new Error('StoreOptions not provided');
    }

    storeOptions.reply.clearCookie(name);
  }
}

test('get - should throw when no storeOptions provided', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());

  await expect(store.get('<identifier>')).rejects.toThrowError('StoreOptions not provided');
});

test('get - should read cookie from request', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = { state: '<state>' };
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>': await encrypt(cookieValue, '<secret>', '<identifier>', Date.now() / 1000),
      },
    },
    reply: {
      setCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  const value = await store.get('<identifier>', storeOptions);
  expect(value).toStrictEqual(expect.objectContaining(cookieValue));
});

test('set - should throw when no storeOptions provided', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());

  await expect(
    store.set('<identifier>', {
      user: { sub: '<sub>' },
      idToken: '<id_token>',
      refreshToken: '<refresh_token>',
      tokenSets: [],
      internal: { sid: '<sid>', createdAt: 1 },
    })
  ).rejects.toThrowError('StoreOptions not provided');
});

test('set - should call reply to set the cookie', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
  };
  const setCookieMock = vi.fn();
  const storeOptions = {
    request: {
      cookies: {},
    },
    reply: {
      setCookie: setCookieMock,
    },
  } as unknown as StoreOptions;

  await store.set('<identifier>', cookieValue, false, storeOptions);

  const args = setCookieMock.mock.calls[0];
  const encryptedCookieValue = args![1];
  const decryptedCookieValue = await decrypt(encryptedCookieValue, '<secret>', '<identifier>');

  expect(args![0]).toBe('<identifier>.0');
  expect(decryptedCookieValue).toStrictEqual(expect.objectContaining(cookieValue));
  expect(args![2]).toMatchObject(
    expect.objectContaining({
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 86400,
    })
  );
});

test('set - should call reply to set the cookie with chunks', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>'.repeat(175), // Increase the cookie size
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
    foo: 'bar'.repeat(100),
  };
  const setCookieMock = vi.fn();
  const storeOptions = {
    request: {
      cookies: {},
    },
    reply: {
      setCookie: setCookieMock,
    },
  } as unknown as StoreOptions;

  await store.set('<identifier>', cookieValue, false, storeOptions);

  const args = setCookieMock.mock.calls[0];
  const args2 = setCookieMock.mock.calls[1];
  const encryptedCookieValue = args![1];
  const encryptedCookieValue2 = args2![1];
  const decryptedCookieValue = await decrypt(encryptedCookieValue + encryptedCookieValue2, '<secret>', '<identifier>');

  expect(args![0]).toBe('<identifier>.0');
  expect(args2![0]).toBe('<identifier>.1');
  expect(decryptedCookieValue).toStrictEqual(expect.objectContaining(cookieValue));
  expect(args![2]).toMatchObject(
    expect.objectContaining({
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 86400,
    })
  );
});

test('get - should reassemble chunks in order when the identifier contains a dot', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>'.repeat(175), // Increase the cookie size
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
    foo: 'bar'.repeat(100),
  };
  const setCookieMock = vi.fn();
  await store.set('my.sess', cookieValue, false, {
    request: { cookies: {} },
    reply: { setCookie: setCookieMock },
  } as unknown as StoreOptions);

  expect(setCookieMock.mock.calls.length).toBeGreaterThan(1);

  // Present the chunks in reverse order so the result depends on sorting by chunk index.
  const cookies = Object.fromEntries(
    setCookieMock.mock.calls.map(([name, value]) => [name as string, value as string]).reverse()
  );
  const value = await store.get('my.sess', { request: { cookies }, reply: {} } as unknown as StoreOptions);

  expect(value).toStrictEqual(expect.objectContaining(cookieValue));
});

test('set - should remove unexisting cookie chunks', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>'.repeat(175), // Increase the cookie size
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
    foo: 'bar'.repeat(100),
  };
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>.0': 'existing',
        '<identifier>.1': 'existing',
        '<identifier>.2': 'existing',
        '<identifier>.3': 'existing',
      },
    },
    reply: {
      setCookie: vi.fn(),
      clearCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  await store.set('<identifier>', cookieValue, false, storeOptions);

  expect(storeOptions.reply.clearCookie).toHaveBeenCalledTimes(2);
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledTimes(2);
  expect(storeOptions.reply.clearCookie).toHaveBeenNthCalledWith(1, '<identifier>.2');
  expect(storeOptions.reply.clearCookie).toHaveBeenNthCalledWith(2, '<identifier>.3');
});

test('delete - should throw when no storeOptions provided', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());

  await expect(store.delete('<identifier>')).rejects.toThrowError('StoreOptions not provided');
});

test('delete - should call reply to clear the cookie', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>.0': 'existing',
        '<identifier>.1': 'existing',
      },
    },
    reply: {
      clearCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  await store.delete('<identifier>', storeOptions);
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledTimes(2);
  expect(storeOptions.reply.clearCookie).toHaveBeenNthCalledWith(1, '<identifier>.0');
  expect(storeOptions.reply.clearCookie).toHaveBeenNthCalledWith(2, '<identifier>.1');
});

test('set - caps the cookie maxAge at sessionExpiresAt when the ceiling is sooner than idle/absolute', async () => {
  const store = new StatelessStateStore(
    {
      secret: '<secret>',
      rolling: true,
      absoluteDuration: 60 * 60 * 24 * 3,
      inactivityDuration: 60 * 60 * 24 * 1,
    },
    new TestCookieHandler()
  );

  const setCookie = vi.fn();
  const storeOptions = {
    request: { cookies: {} },
    reply: { setCookie },
  } as unknown as StoreOptions;

  const now = Math.floor(Date.now() / 1000);
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: now + 100, // ceiling much sooner than the multi-day idle/absolute defaults
    internal: { sid: '<sid>', createdAt: now },
  };

  await store.set('__a0_session', stateData, false, storeOptions);

  // TestCookieHandler forwards options as the 3rd arg to reply.setCookie(name, value, options).
  const maxAges = setCookie.mock.calls
    .map((call) => (call[2] as CookieSerializeOptions | undefined)?.maxAge)
    .filter((v): v is number => typeof v === 'number');

  expect(maxAges.length).toBeGreaterThan(0);
  expect(Math.max(...maxAges)).toBeLessThanOrEqual(101); // capped at the ~100s ceiling, not days
});

test('set - caps the cookie maxAge at sessionExpiresAt in non-rolling mode', async () => {
  const store = new StatelessStateStore(
    {
      secret: '<secret>',
      rolling: false,
      absoluteDuration: 60 * 60 * 24 * 3,
    },
    new TestCookieHandler()
  );

  const setCookie = vi.fn();
  const storeOptions = {
    request: { cookies: {} },
    reply: { setCookie },
  } as unknown as StoreOptions;

  const now = Math.floor(Date.now() / 1000);
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    sessionExpiresAt: now + 100, // ceiling much sooner than the 3-day absolute duration
    internal: { sid: '<sid>', createdAt: now },
  };

  await store.set('__a0_session', stateData, false, storeOptions);

  // TestCookieHandler forwards options as the 3rd arg to reply.setCookie(name, value, options).
  const maxAges = setCookie.mock.calls
    .map((call) => (call[2] as CookieSerializeOptions | undefined)?.maxAge)
    .filter((v): v is number => typeof v === 'number');

  expect(maxAges.length).toBeGreaterThan(0);
  expect(Math.max(...maxAges)).toBeLessThanOrEqual(101); // capped at the ~100s ceiling, not the 3-day absolute
});

test('get - should ignore cookies that only start with the identifier', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = { state: '<state>' };
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>.0': await encrypt(cookieValue, '<secret>', '<identifier>', Date.now() / 1000),
        '<identifier>_theme': 'dark',
        '<identifier>.x': 'not-a-chunk',
        '<identifier>.1.2': 'not-a-chunk',
      },
    },
    reply: {
      setCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  const value = await store.get('<identifier>', storeOptions);
  expect(value).toStrictEqual(expect.objectContaining(cookieValue));
});

test('set - should not remove cookies that only start with the identifier', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
  };
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>.0': 'existing',
        '<identifier>.1': 'existing',
        '<identifier>': 'unchunked',
        '<identifier>_theme': 'dark',
        '<identifier>.x': 'not-a-chunk',
      },
    },
    reply: {
      setCookie: vi.fn(),
      clearCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  await store.set('<identifier>', cookieValue, false, storeOptions);

  // The unchunked `<identifier>` cookie belongs to the store too, so it is removed once the chunks are written.
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledTimes(2);
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledWith('<identifier>.1');
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledWith('<identifier>');
});

test('delete - should only remove the cookies of the identifier', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>.0': 'existing',
        '<identifier>.1': 'existing',
        '<identifier>': 'unchunked',
        '<identifier>_theme': 'dark',
      },
    },
    reply: {
      clearCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  await store.delete('<identifier>', storeOptions);

  expect(storeOptions.reply.clearCookie).toHaveBeenCalledTimes(3);
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledWith('<identifier>.0');
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledWith('<identifier>.1');
  expect(storeOptions.reply.clearCookie).toHaveBeenCalledWith('<identifier>');
});

test('get - should read the chunks, not the unchunked cookie, when both exist', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = { state: '<state>' };
  const storeOptions = {
    request: {
      cookies: {
        '<identifier>': await encrypt({ state: '<stale_state>' }, '<secret>', '<identifier>', Date.now() / 1000),
        '<identifier>.0': await encrypt(cookieValue, '<secret>', '<identifier>', Date.now() / 1000),
      },
    },
    reply: {
      setCookie: vi.fn(),
    },
  } as unknown as StoreOptions;

  const value = await store.get('<identifier>', storeOptions);
  expect(value).toStrictEqual(expect.objectContaining(cookieValue));
});

test('should not read, rewrite or remove the chunks of a store whose identifier starts with its own', async () => {
  // For example a session identifier `auth0` next to an anonymous session identifier `auth0_anon`.
  const store = new StatelessStateStore({ secret: '<secret>' }, new TestCookieHandler());
  const cookieValue = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
  };
  const cookies = {
    'auth0.0': await encrypt(cookieValue, '<secret>', 'auth0', Date.now() / 1000),
    'auth0_anon.0': 'anonymous-session-chunk',
    'auth0_anon.1': 'anonymous-session-chunk',
  };
  const makeStoreOptions = () =>
    ({
      request: { cookies },
      reply: { setCookie: vi.fn(), clearCookie: vi.fn() },
    }) as unknown as StoreOptions;

  expect(await store.get('auth0', makeStoreOptions())).toStrictEqual(expect.objectContaining(cookieValue));

  const setOptions = makeStoreOptions();
  await store.set('auth0', cookieValue, false, setOptions);
  expect(setOptions.reply.clearCookie).not.toHaveBeenCalled();

  const deleteOptions = makeStoreOptions();
  await store.delete('auth0', deleteOptions);
  expect(deleteOptions.reply.clearCookie).toHaveBeenCalledTimes(1);
  expect(deleteOptions.reply.clearCookie).toHaveBeenCalledWith('auth0.0');
});

test.each([
  { rolling: undefined, rolls: true },
  { rolling: true, rolls: true },
  { rolling: false, rolls: false },
  // A caller that isn't type-checked (JavaScript, or a value read from configuration) can pass null.
  { rolling: null as unknown as boolean, rolls: false },
])('set - rolling: $rolling, the cookie maxAge follows the inactivity duration: $rolls', async ({ rolling, rolls }) => {
  const store = new StatelessStateStore(
    { secret: '<secret>', rolling, inactivityDuration: 100, absoluteDuration: 1000 },
    new TestCookieHandler()
  );

  const setCookie = vi.fn();
  const storeOptions = {
    request: { cookies: {} },
    reply: { setCookie },
  } as unknown as StoreOptions;

  const now = Math.floor(Date.now() / 1000);
  const stateData: StateData = {
    user: { sub: '<sub>' },
    idToken: '<id_token>',
    refreshToken: '<refresh_token>',
    tokenSets: [],
    internal: { sid: '<sid>', createdAt: now },
  };

  await store.set('__a0_session', stateData, false, storeOptions);

  const maxAges = setCookie.mock.calls
    .map((call) => (call[2] as CookieSerializeOptions | undefined)?.maxAge)
    .filter((v): v is number => typeof v === 'number');

  expect(maxAges.length).toBeGreaterThan(0);
  if (rolls) {
    expect(Math.max(...maxAges)).toBeLessThanOrEqual(100); // the inactivity duration
  } else {
    expect(Math.max(...maxAges)).toBe(1000); // the absolute duration
  }
});

const sessionOfSize = (padding: number, refreshToken: string) => ({
  user: { sub: '<sub>' },
  idToken: '<id_token>'.repeat(padding),
  refreshToken,
  tokenSets: [],
  internal: { sid: '<sid>', createdAt: Date.now() / 1000 },
});

test('get - returns the session saved earlier in the same request when the handler reads its own writes', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new ReadAfterWriteCookieHandler());
  const request = newRequest();

  await store.set('<identifier>', sessionOfSize(1, '<refresh_token_1>'), false, request);
  expect(await store.get('<identifier>', request)).toStrictEqual(
    expect.objectContaining({ refreshToken: '<refresh_token_1>' })
  );

  // A second save in the same request replaces the first one for later reads.
  await store.set('<identifier>', sessionOfSize(1, '<refresh_token_2>'), false, request);
  expect(await store.get('<identifier>', request)).toStrictEqual(
    expect.objectContaining({ refreshToken: '<refresh_token_2>' })
  );
});

test('get - returns nothing after delete in the same request when the handler reads its own writes', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new ReadAfterWriteCookieHandler());
  const request = newRequest();

  await store.set('<identifier>', sessionOfSize(1, '<refresh_token_1>'), false, request);
  await store.delete('<identifier>', request);

  expect(await store.get('<identifier>', request)).toBeUndefined();
  expect(browserJarAfter({}, request)).toEqual({});
});

test('set - leaves a session the next request can read when a second save in the same request needs fewer chunks', async () => {
  const store = new StatelessStateStore({ secret: '<secret>' }, new ReadAfterWriteCookieHandler());
  // The browser starts with a one chunk session.
  const first = newRequest();
  await store.set('<identifier>', sessionOfSize(1, '<refresh_token_0>'), false, first);
  const sent = browserJarAfter({}, first);

  const request = newRequest(sent);
  const { cookies } = request.request;
  await store.set('<identifier>', sessionOfSize(1000, '<refresh_token_1>'), false, request); // a few chunks
  expect(Object.keys(cookies).length).toBeGreaterThan(2);
  await store.set('<identifier>', sessionOfSize(1, '<refresh_token_2>'), false, request); // one chunk

  const jar = browserJarAfter(sent, request);

  // No leftover chunk from the first save, and the next request can decrypt what the browser holds.
  expect(Object.keys(jar)).toEqual(['<identifier>.0']);
  expect(await store.get('<identifier>', newRequest(jar))).toStrictEqual(
    expect.objectContaining({ refreshToken: '<refresh_token_2>' })
  );
});
