import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import {
  createCapturingFetch,
  composeRequestFetch,
  combineSignals,
  createTimeoutFetch,
  isValidHttpTimeout,
  HTTP_TIMEOUT_MESSAGE,
} from './request-fetch.js';
import { getTelemetryConfig } from './telemetry.js';
import { VALID_HTTP_TIMEOUTS, INVALID_HTTP_TIMEOUTS } from './test-utils/http-timeout-values.js';
import type { RequestOptions } from './types.js';

const server = setupServer(
  http.post('https://auth0.local/custom/token', () =>
    HttpResponse.json({ access_token: 'tok123', token_type: 'Bearer', expires_in: 3600 })
  )
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterAll(() => server.close());
beforeEach(() => server.resetHandlers());

describe('createCapturingFetch', () => {
  describe('types', () => {
    it('returns object with getCapturedResponse method', () => {
      const cf = createCapturingFetch(fetch);
      expect(typeof cf).toBe('function');
      expect(typeof cf.getCapturedResponse).toBe('function');
    });
  });

  describe('capture behavior', () => {
    it('stores cloned response — caller gets fresh body', async () => {
      const cf = createCapturingFetch(fetch);
      await cf('https://auth0.local/custom/token', { method: 'POST' });
      const captured = cf.getCapturedResponse();

      expect(captured).toBeInstanceOf(Response);
      expect(captured!.bodyUsed).toBe(false);
      const body = await captured!.json();
      expect(body).toHaveProperty('access_token');
    });

    it('two instances do not share state', async () => {
      const cf1 = createCapturingFetch(fetch);
      const cf2 = createCapturingFetch(fetch);
      await cf1('https://auth0.local/custom/token', { method: 'POST' });

      expect(cf1.getCapturedResponse()).toBeInstanceOf(Response);
      expect(cf2.getCapturedResponse()).toBeUndefined();
    });

    it('drops the earlier response when a later request fails without a response', async () => {
      let calls = 0;
      const cf = createCapturingFetch((async () => {
        calls += 1;
        if (calls === 2) {
          throw new TypeError('network down');
        }
        return new Response('{}', { status: 400 });
      }) as typeof fetch);

      await cf('https://auth0.local/custom/token', { method: 'POST' });
      expect(cf.getCapturedResponse()?.status).toBe(400);

      await expect(cf('https://auth0.local/custom/token', { method: 'POST' })).rejects.toThrow('network down');
      expect(cf.getCapturedResponse()).toBeUndefined();
    });

    it('getCapturedResponse returns undefined before first call', () => {
      const cf = createCapturingFetch(fetch);
      expect(cf.getCapturedResponse()).toBeUndefined();
    });

    it('cloned body is readable after wrapper returns', async () => {
      const cf = createCapturingFetch(fetch);
      const originalResponse = await cf('https://auth0.local/custom/token', { method: 'POST' });

      // Consume original
      await originalResponse.json();
      const captured = cf.getCapturedResponse()!;

      expect(originalResponse.bodyUsed).toBe(true);
      expect(captured.bodyUsed).toBe(false);
      const clonedBody = await captured.json();
      expect(clonedBody.access_token).toBe('tok123');
    });
  });

  describe('negative cases', () => {
    it('getCapturedResponse returns undefined before any fetch call', () => {
      const cf = createCapturingFetch(fetch);
      expect(cf.getCapturedResponse()).toBeUndefined();
    });
  });
});

describe('composeRequestFetch', () => {
  describe('reserved header filtering', () => {
    it('drops Authorization header (case-insensitive)', async () => {
      const capturedHeaders: Record<string, string> = {};
      const stubBaseFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.headers) {
          const headers = new Headers(init.headers);
          headers.forEach((value, key) => {
            capturedHeaders[key.toLowerCase()] = value;
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const telemetryConfig = getTelemetryConfig();
      const requestOptions: RequestOptions = {
        headers: {
          'Authorization': 'attacker-value',
          'authorization': 'attacker-value-2',
          'X-Custom': 'ok',
        },
      };

      const composedFetch = composeRequestFetch(stubBaseFetch, requestOptions, telemetryConfig);
      await composedFetch('https://example.com/api', { method: 'POST' });

      // Authorization headers should be dropped (case-insensitive)
      expect(capturedHeaders['authorization']).toBeUndefined();
      expect(capturedHeaders['Authorization']).toBeUndefined();
      // Custom headers should be preserved
      expect(capturedHeaders['x-custom']).toBe('ok');
    });

    it('drops Auth0-Client header (case-insensitive)', async () => {
      const capturedHeaders: Record<string, string> = {};
      const stubBaseFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.headers) {
          const headers = new Headers(init.headers);
          headers.forEach((value, key) => {
            capturedHeaders[key.toLowerCase()] = value;
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const telemetryConfig = getTelemetryConfig();
      const requestOptions: RequestOptions = {
        headers: {
          'Auth0-Client': 'attacker-client',
          'auth0-client': 'attacker-client-2',
          'X-Custom': 'ok',
        },
      };

      const composedFetch = composeRequestFetch(stubBaseFetch, requestOptions, telemetryConfig);
      await composedFetch('https://example.com/api', { method: 'POST' });

      // Auth0-Client headers should be dropped (case-insensitive)
      expect(capturedHeaders['auth0-client']).not.toBe('attacker-client');
      expect(capturedHeaders['auth0-client']).not.toBe('attacker-client-2');
      // Custom headers should be preserved
      expect(capturedHeaders['x-custom']).toBe('ok');
    });

    it('preserves non-reserved headers', async () => {
      const capturedHeaders: Record<string, string> = {};
      const stubBaseFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.headers) {
          const headers = new Headers(init.headers);
          headers.forEach((value, key) => {
            capturedHeaders[key.toLowerCase()] = value;
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const telemetryConfig = getTelemetryConfig();
      const requestOptions: RequestOptions = {
        headers: {
          'X-Custom-Header': 'custom-value',
          'Content-Type': 'application/json',
          'X-Request-ID': 'req-123',
        },
      };

      const composedFetch = composeRequestFetch(stubBaseFetch, requestOptions, telemetryConfig);
      await composedFetch('https://example.com/api', { method: 'POST' });

      expect(capturedHeaders['x-custom-header']).toBe('custom-value');
      expect(capturedHeaders['content-type']).toBe('application/json');
      expect(capturedHeaders['x-request-id']).toBe('req-123');
    });

    it('CR-08: preserves Request.headers + merges init.headers + caller headers, filters reserved', async () => {
      const capturedHeaders: Record<string, string> = {};
      const stubBaseFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.headers) {
          const headers = new Headers(init.headers);
          headers.forEach((value, key) => {
            capturedHeaders[key.toLowerCase()] = value;
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const telemetryConfig = getTelemetryConfig();
      const requestOptions: RequestOptions = {
        headers: {
          'x-add': '2',
          'authorization': 'attacker',
        },
      };

      const composedFetch = composeRequestFetch(stubBaseFetch, requestOptions, telemetryConfig);
      const request = new Request('https://example.com/api', {
        headers: {
          'authorization': 'Bearer sdk',
          'x-keep': '1',
        },
      });
      await composedFetch(request);

      expect(capturedHeaders['x-keep']).toBe('1');
      expect(capturedHeaders['x-add']).toBe('2');
      expect(capturedHeaders['authorization']).toBe('Bearer sdk');
    });
  });
});

describe('combineSignals', () => {
  let originalAny: typeof AbortSignal.any;
  beforeEach(() => {
    originalAny = AbortSignal.any;
  });
  afterEach(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = originalAny;
  });

  it('returns combined signal when both present and AbortSignal.any is undefined (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerController = new AbortController();
    const initController = new AbortController();

    const { signal, cleanup } = combineSignals(callerController.signal, initController.signal);

    expect(signal).toBeDefined();
    expect(signal).not.toBe(callerController.signal);
    expect(signal).not.toBe(initController.signal);
    expect(cleanup).toBeInstanceOf(Function);

    // Abort caller signal → combined signal aborts with caller's reason
    callerController.abort('caller-reason');
    expect(signal!.aborted).toBe(true);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((signal as any).reason).toBe('caller-reason');

    cleanup!();
  });

  it('propagates init signal abort with init reason (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerController = new AbortController();
    const initController = new AbortController();

    const { signal, cleanup } = combineSignals(callerController.signal, initController.signal);

    // Abort init signal → combined signal aborts with init's reason
    initController.abort('init-reason');
    expect(signal!.aborted).toBe(true);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((signal as any).reason).toBe('init-reason');

    cleanup!();
  });

  it('detaches listeners from non-firing source on first abort (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerController = new AbortController();
    const initController = new AbortController();

    const removeEventListenerSpy = vi.spyOn(initController.signal, 'removeEventListener');

    const { cleanup } = combineSignals(callerController.signal, initController.signal);

    // Abort caller → init listener should be removed
    callerController.abort();
    expect(removeEventListenerSpy).toHaveBeenCalledWith('abort', expect.any(Function));

    cleanup!();
  });

  it('short-circuits when caller signal is already aborted (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerSignal = AbortSignal.abort('already-aborted');
    const initController = new AbortController();

    const addEventListenerSpy = vi.spyOn(initController.signal, 'addEventListener');

    const { signal: combinedSignal, cleanup } = combineSignals(callerSignal, initController.signal);

    expect(combinedSignal!.aborted).toBe(true);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((combinedSignal as any).reason).toBe('already-aborted');
    expect(cleanup).toBeUndefined();
    expect(addEventListenerSpy).not.toHaveBeenCalled();
  });

  it('short-circuits when init signal is already aborted (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerController = new AbortController();
    const initSignal = AbortSignal.abort('init-aborted');

    const addEventListenerSpy = vi.spyOn(callerController.signal, 'addEventListener');

    const { signal: combinedSignal, cleanup } = combineSignals(callerController.signal, initSignal);

    expect(combinedSignal!.aborted).toBe(true);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((combinedSignal as any).reason).toBe('init-aborted');
    expect(cleanup).toBeUndefined();
    expect(addEventListenerSpy).not.toHaveBeenCalled();
  });

  it('cleanup after normal completion does not throw (fallback path)', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const callerController = new AbortController();
    const initController = new AbortController();

    const { signal, cleanup } = combineSignals(callerController.signal, initController.signal);

    expect(signal).toBeDefined();
    expect(() => cleanup!()).not.toThrow();
  });

  it('uses native AbortSignal.any when available (no cleanup)', () => {
    // Native AbortSignal.any is present by default in Node 20+
    const callerController = new AbortController();
    const initController = new AbortController();

    const { signal, cleanup } = combineSignals(callerController.signal, initController.signal);

    expect(signal).toBeDefined();
    expect(cleanup).toBeUndefined();
  });

  it('returns caller signal when init is null', () => {
    const callerController = new AbortController();
    const { signal, cleanup } = combineSignals(callerController.signal, null);

    expect(signal).toBe(callerController.signal);
    expect(cleanup).toBeUndefined();
  });

  it('returns init signal when caller is undefined', () => {
    const initController = new AbortController();
    const { signal, cleanup } = combineSignals(undefined, initController.signal);

    expect(signal).toBe(initController.signal);
    expect(cleanup).toBeUndefined();
  });
});

describe('isValidHttpTimeout', () => {
  it.each(VALID_HTTP_TIMEOUTS)('accepts %s', (value) => {
    expect(isValidHttpTimeout(value)).toBe(true);
  });

  it.each(INVALID_HTTP_TIMEOUTS)('rejects %s', (value) => {
    expect(isValidHttpTimeout(value)).toBe(false);
  });

  it('exposes the message', () => {
    expect(HTTP_TIMEOUT_MESSAGE).toBe('httpTimeout must be a positive integer (milliseconds)');
  });
});

describe('createTimeoutFetch', () => {
  // A fetch that answers after `delayMs`, or rejects with the signal's reason when the request is aborted first,
  // as a real fetch does.
  const slowFetch = (delayMs: number) =>
    vi.fn(
      (_input: RequestInfo | URL, init?: RequestInit) =>
        new Promise<Response>((resolve, reject) => {
          const signal = init?.signal;
          if (signal?.aborted) {
            reject(signal.reason);
            return;
          }
          const timer = setTimeout(() => resolve(new Response('ok')), delayMs);
          signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(signal.reason);
          });
        })
    );

  let originalAny: typeof AbortSignal.any;
  beforeEach(() => {
    originalAny = AbortSignal.any;
  });
  afterEach(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = originalAny;
  });

  it.each(INVALID_HTTP_TIMEOUTS)('throws a TypeError at creation for %s', (value) => {
    expect(() => createTimeoutFetch(fetch, value as number)).toThrow(new TypeError(HTTP_TIMEOUT_MESSAGE));
  });

  it.each([
    [150, 150],
    [2147483647, 2147483647],
    // 30 days: a timer of this length would be set to 1 ms by Node.
    [2592000000, 2147483647],
    [Number.MAX_SAFE_INTEGER, 2147483647],
  ])('a limit of %s ms becomes a timer of %s ms', async (limit, timer) => {
    const timeoutSpy = vi.spyOn(AbortSignal, 'timeout');

    await createTimeoutFetch(async () => new Response('body'), limit)('https://auth0.local/x');

    expect(timeoutSpy).toHaveBeenCalledWith(timer);
    timeoutSpy.mockRestore();
  });

  it('does not abort a request at once for a limit above the largest timer', async () => {
    const started = Date.now();

    const response = await createTimeoutFetch(slowFetch(50), 2592000000)('https://auth0.local/x');

    expect(await response.text()).toBe('ok');
    expect(Date.now() - started).toBeGreaterThanOrEqual(40);
  });

  it('returns a response that is faster than the limit unchanged', async () => {
    const response = new Response('body');
    const baseFetch = vi.fn(async () => response);

    const result = await createTimeoutFetch(baseFetch, 1000)('https://auth0.local/x');

    expect(result).toBe(response);
    expect(baseFetch).toHaveBeenCalledWith(
      'https://auth0.local/x',
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    );
  });

  it('rejects a request slower than the limit with a TimeoutError', async () => {
    const started = Date.now();

    await expect(createTimeoutFetch(slowFetch(1000), 50)('https://auth0.local/x')).rejects.toMatchObject({
      name: 'TimeoutError',
    });
    expect(Date.now() - started).toBeLessThan(900);
  });

  it('a caller signal that aborts first wins and keeps its reason', async () => {
    const caller = new AbortController();
    setTimeout(() => caller.abort(new Error('caller cancelled')), 20);

    await expect(
      createTimeoutFetch(slowFetch(1000), 500)('https://auth0.local/x', { signal: caller.signal })
    ).rejects.toThrow('caller cancelled');
  });

  it('keeps the signal of a Request input, so aborting it still cancels the request', async () => {
    const caller = new AbortController();
    setTimeout(() => caller.abort(new Error('caller cancelled')), 20);
    const request = new Request('https://auth0.local/x', { signal: caller.signal });

    await expect(createTimeoutFetch(slowFetch(1000), 500)(request)).rejects.toThrow('caller cancelled');
  });

  it('an explicit init.signal of null detaches the signal of a Request input', async () => {
    const caller = new AbortController();
    caller.abort(new Error('caller cancelled'));
    const request = new Request('https://auth0.local/x', { signal: caller.signal });

    const response = await createTimeoutFetch(slowFetch(10), 500)(request, { signal: null });

    expect(await response.text()).toBe('ok');
  });

  it('the limit wins over a caller signal that is still pending', async () => {
    const caller = new AbortController();

    await expect(
      createTimeoutFetch(slowFetch(1000), 50)('https://auth0.local/x', { signal: caller.signal })
    ).rejects.toMatchObject({ name: 'TimeoutError' });
    expect(caller.signal.aborted).toBe(false);
  });

  it('works when AbortSignal.any is undefined, for a caller abort and for the limit', async () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (AbortSignal as any).any = undefined;

    const caller = new AbortController();
    setTimeout(() => caller.abort(new Error('caller cancelled')), 20);
    await expect(
      createTimeoutFetch(slowFetch(1000), 500)('https://auth0.local/x', { signal: caller.signal })
    ).rejects.toThrow('caller cancelled');

    await expect(
      createTimeoutFetch(slowFetch(1000), 50)('https://auth0.local/x', { signal: new AbortController().signal })
    ).rejects.toMatchObject({ name: 'TimeoutError' });
  });

  it('does not mutate the caller init', async () => {
    const caller = new AbortController();
    const init: RequestInit = { method: 'POST', headers: { 'x-a': '1' }, signal: caller.signal };
    const snapshot = { ...init };
    const baseFetch = vi.fn<typeof fetch>(async () => new Response('ok'));

    await createTimeoutFetch(baseFetch, 1000)('https://auth0.local/x', init);

    expect(init).toEqual(snapshot);
    expect(init.signal).toBe(caller.signal);
    const passed = baseFetch.mock.calls[0]![1] as RequestInit;
    expect(passed).not.toBe(init);
    expect(passed.method).toBe('POST');
    expect(passed.signal).not.toBe(caller.signal);
  });
});
