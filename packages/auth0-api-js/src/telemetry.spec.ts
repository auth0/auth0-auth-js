import { describe, expect, test, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { InvalidConfigurationError } from './errors.js';
import {
  createTelemetryFetch,
  encodeBase64Utf8,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  resolveTelemetryConfig,
} from './telemetry.js';

const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf-8')) as {
  name: string;
  version: string;
};

function decode(headerValue: string): unknown {
  const binary = atob(headerValue);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

describe('build constants', () => {
  test('come from package.json', () => {
    expect(PACKAGE_NAME).toBe('@auth0/auth0-api-js');
    expect(PACKAGE_NAME).toBe(pkg.name);
    expect(PACKAGE_VERSION).toBe(pkg.version);
  });
});

describe('resolveTelemetryConfig', () => {
  test('defaults to the SDK identity with no env', () => {
    const resolved = resolveTelemetryConfig(undefined);
    expect(resolved.enabled).toBe(true);
    if (!resolved.enabled) throw new Error('unreachable');
    expect(resolved.payload).toEqual({ name: pkg.name, version: pkg.version });
    expect(decode(resolved.headerValue)).toStrictEqual({ name: pkg.name, version: pkg.version });
  });

  test('a wrapper identity puts the core version under env', () => {
    const resolved = resolveTelemetryConfig({ name: '@auth0/ai-mcp', version: '1.2.3' });
    if (!resolved.enabled) throw new Error('expected enabled');
    expect(decode(resolved.headerValue)).toStrictEqual({
      name: '@auth0/ai-mcp',
      version: '1.2.3',
      env: { [pkg.name]: pkg.version },
    });
  });

  test('enabled: true with a wrapper identity is accepted', () => {
    const resolved = resolveTelemetryConfig({ enabled: true, name: 'w', version: '1' });
    expect(resolved.enabled).toBe(true);
  });

  test('enabled: false disables, even with stray fields', () => {
    expect(resolveTelemetryConfig({ enabled: false })).toEqual({ enabled: false });
    expect(resolveTelemetryConfig({ enabled: false, name: 'x' })).toEqual({ enabled: false });
  });

  test('snapshots the option at resolution time', () => {
    const option = { name: 'w', version: '1' };
    const resolved = resolveTelemetryConfig(option);
    option.name = 'changed';
    if (!resolved.enabled) throw new Error('expected enabled');
    expect((decode(resolved.headerValue) as { name: string }).name).toBe('w');
    expect(Object.isFrozen(resolved)).toBe(true);
    expect(Object.isFrozen(resolved.payload)).toBe(true);
  });

  // T-6
  test.each([
    ['a string', 'x'],
    ['null', null],
    ['an array', []],
    ['a non-boolean enabled', { enabled: 'no' }],
    ['an empty object', {}],
    ['enabled: true alone', { enabled: true }],
    ['a missing version', { name: 'a' }],
    ['a missing name', { version: '1' }],
    ['an empty name', { name: '', version: '1' }],
    ['a whitespace name', { name: ' ', version: '1' }],
    ['an empty version', { name: 'a', version: '' }],
    ['a whitespace version', { name: 'a', version: '\t ' }],
    ['a non-string name', { name: 1, version: '1' }],
    ['a non-string version', { name: 'a', version: 1 }],
  ])('rejects %s', (_label, value) => {
    expect(() => resolveTelemetryConfig(value)).toThrow(InvalidConfigurationError);
    expect(() => resolveTelemetryConfig(value)).toThrow(/^Invalid telemetry configuration/);
  });
});

// T-7
describe('encodeBase64Utf8', () => {
  test('encodes non-ASCII without throwing and round-trips through UTF-8', () => {
    const json = JSON.stringify({ name: 'é-wrapper', version: '1.0.0-ünï' });
    expect(() => btoa(json.replace('é', '\u{1F600}'))).toThrow();
    const encoded = encodeBase64Utf8(json);
    expect(decode(encoded)).toStrictEqual({ name: 'é-wrapper', version: '1.0.0-ünï' });
  });

  test('handles characters outside the BMP', () => {
    const json = JSON.stringify({ name: 'wrapper-\u{1F600}', version: '1' });
    expect(decode(encodeBase64Utf8(json))).toStrictEqual({ name: 'wrapper-\u{1F600}', version: '1' });
  });

  test('a non-ASCII wrapper name resolves to a decodable header', () => {
    const resolved = resolveTelemetryConfig({ name: 'é-wrapper', version: '1' });
    if (!resolved.enabled) throw new Error('expected enabled');
    expect((decode(resolved.headerValue) as { name: string }).name).toBe('é-wrapper');
  });

  test('matches btoa for ASCII input', () => {
    expect(encodeBase64Utf8('{"name":"a","version":"1"}')).toBe(btoa('{"name":"a","version":"1"}'));
  });
});

describe('createTelemetryFetch', () => {
  const enabled = resolveTelemetryConfig({ name: 'w', version: '1' });

  test('returns the base fetch unchanged when disabled', () => {
    const base = vi.fn() as unknown as typeof fetch;
    expect(createTelemetryFetch(base, resolveTelemetryConfig({ enabled: false }))).toBe(base);
  });

  test('sets the header and keeps init headers', async () => {
    const base = vi.fn(async () => new Response('ok'));
    const wrapped = createTelemetryFetch(base as unknown as typeof fetch, enabled);
    await wrapped('https://example.com/', { method: 'POST', headers: { 'X-Test': '1' } });
    const [, init] = base.mock.calls[0] as unknown as [string, RequestInit];
    const headers = new Headers(init.headers);
    expect(headers.get('x-test')).toBe('1');
    expect(headers.get('auth0-client')).toBe(enabled.enabled && enabled.headerValue);
    expect(init.method).toBe('POST');
  });

  test('merges Request headers, then init headers, and replaces a caller Auth0-Client', async () => {
    const base = vi.fn(async () => new Response('ok'));
    const wrapped = createTelemetryFetch(base as unknown as typeof fetch, enabled);
    const request = new Request('https://example.com/', {
      headers: { 'X-From-Request': 'r', 'X-Both': 'request', 'Auth0-Client': 'spoofed' },
    });
    await wrapped(request, { headers: { 'X-Both': 'init' } });
    const [input, init] = base.mock.calls[0] as unknown as [Request, RequestInit];
    expect(input).toBe(request);
    const headers = new Headers(init.headers);
    expect(headers.get('x-from-request')).toBe('r');
    expect(headers.get('x-both')).toBe('init');
    expect(headers.get('auth0-client')).toBe(enabled.enabled && enabled.headerValue);
  });

  test('replaces a caller Auth0-Client set in init headers', async () => {
    const base = vi.fn(async () => new Response('ok'));
    const wrapped = createTelemetryFetch(base as unknown as typeof fetch, enabled);
    await wrapped('https://example.com/', { headers: [['auth0-client', 'spoofed'], ['x-test', '1']] });
    const [, init] = base.mock.calls[0] as unknown as [string, RequestInit];
    const headers = new Headers(init.headers);
    expect(headers.get('auth0-client')).toBe(enabled.enabled && enabled.headerValue);
    expect(headers.get('x-test')).toBe('1');
  });

  test('propagates a base fetch rejection unchanged', async () => {
    const failure = new TypeError('fetch failed');
    const wrapped = createTelemetryFetch((async () => {
      throw failure;
    }) as unknown as typeof fetch, enabled);
    await expect(wrapped('https://example.com/')).rejects.toBe(failure);
  });
});

// T-8
describe('no environment reads', () => {
  test('telemetry.ts reads no process global or environment', () => {
    const source = readFileSync(fileURLToPath(new URL('./telemetry.ts', import.meta.url)), 'utf-8');
    expect(source).not.toMatch(/\bprocess\b/);
    expect(source).not.toMatch(/import\.meta/);
    expect(source).not.toMatch(/\bDeno\.|\bBun\./);
    expect(source).not.toMatch(/\bBuffer\b/);
  });
});
