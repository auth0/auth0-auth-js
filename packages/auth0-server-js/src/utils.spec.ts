import { describe, expect, test } from 'vitest';
import type { AuthorizationParameters } from './types.js';
import {
  cacheKeyScope,
  compareScopes,
  digestAnonymousSessionToken,
  mergeScopes,
  normalizeAudience,
  normalizeNullParams,
  resolveAudience,
  resolveAudienceOption,
  audienceLabel,
  DEFAULT_AUDIENCE_LABEL,
} from './utils.js';

test('digestAnonymousSessionToken returns the hex-encoded SHA-256 digest', async () => {
  expect(await digestAnonymousSessionToken('abc')).toBe(
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
});

test('should match scopes when more scopes are available', () => {
  const scopes = 'a b';
  const requiredScopes = 'a';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes', () => {
  const scopes = 'a b';
  const requiredScopes = 'a b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when leading whitespaces in scopes', () => {
  const scopes = '   a b';
  const requiredScopes = 'a b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when trailing whitespaces in scopes', () => {
  const scopes = 'a b   ';
  const requiredScopes = 'a b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when additional whitespaces in scopes', () => {
  const scopes = 'a    b';
  const requiredScopes = 'a b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when leading whitespaces in requiredScopes', () => {
  const scopes = 'a b';
  const requiredScopes = '   a b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when trailing whitespaces in requiredScopes', () => {
  const scopes = 'a b';
  const requiredScopes = 'a b  ';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes when additional whitespaces in requiredScopes', () => {
  const scopes = 'a b';
  const requiredScopes = 'a    b';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match exact scopes in reverse order', () => {
  const scopes = 'a b';
  const requiredScopes = 'b a';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should match when both empty', () => {
  const scopes = '';
  const requiredScopes = '';

  expect(compareScopes(scopes, requiredScopes)).toBe(true);
});

test('should not match when scopes empty', () => {
  const scopes = '';
  const requiredScopes = 'a b c d';

  expect(compareScopes(scopes, requiredScopes)).toBe(false);
});

test('should not match when requiredScopes empty', () => {
  const scopes = 'a b';
  const requiredScopes = '';

  expect(compareScopes(scopes, requiredScopes)).toBe(false);
});

test('should not match when no scope included', () => {
  const scopes = 'a b';
  const requiredScopes = 'c d';

  expect(compareScopes(scopes, requiredScopes)).toBe(false);
});

test('should not match when some scopes not included', () => {
  const scopes = 'a b';
  const requiredScopes = 'a b c d';

  expect(compareScopes(scopes, requiredScopes)).toBe(false);
});

test('should not match when scopes is undefined and requiredScopes empty string', () => {
  expect(compareScopes(undefined,'')).toBe(false);
});

test('normalizeNullParams - returns undefined for no params', () => {
  expect(normalizeNullParams(undefined)).toBeUndefined();
});

test('normalizeNullParams - turns null into undefined and keeps the key', () => {
  const params = { audience: null, scope: '<scope>' } as unknown as AuthorizationParameters;

  const normalized = normalizeNullParams(params);

  expect(normalized).toStrictEqual({ audience: undefined, scope: '<scope>' });
  expect(normalized).toHaveProperty('audience');
});

test('normalizeNullParams - keeps other values as they are', () => {
  const params = { audience: '<audience>', max_age: 0, prompt: '', foo: false } as AuthorizationParameters;

  expect(normalizeNullParams(params)).toStrictEqual(params);
});

test('normalizeNullParams - keeps only the own keys, which are the keys the request carries', () => {
  const params = Object.create({ audience: undefined }) as AuthorizationParameters;
  params.scope = '<scope>';

  const normalized = normalizeNullParams(params);

  expect(normalized).toStrictEqual({ scope: '<scope>' });
  expect(normalized && 'audience' in normalized).toBe(false);
});

test.each([
  ['no call params', undefined, '<client_audience>'],
  ['call params without an audience', { scope: '<scope>' }, '<client_audience>'],
  ['an audience in the call', { audience: '<call_audience>' }, '<call_audience>'],
  ['audience: undefined in the call', { audience: undefined }, undefined],
  ['audience: null in the call', { audience: null }, undefined],
])('resolveAudience - %s', (_, callParams, expected) => {
  expect(resolveAudience({ audience: '<client_audience>' }, callParams as AuthorizationParameters | undefined)).toBe(
    expected
  );
});

test('resolveAudience - returns undefined when neither the client nor the call has an audience', () => {
  expect(resolveAudience(undefined, undefined)).toBeUndefined();
  expect(resolveAudience({ scope: '<scope>' }, { scope: '<scope>' })).toBeUndefined();
});

test('resolveAudience - an inherited audience key, dropped by normalizeNullParams, falls back to the client', () => {
  const params = Object.create({ audience: undefined }) as AuthorizationParameters;

  expect(resolveAudience({ audience: '<client_audience>' }, normalizeNullParams(params))).toBe('<client_audience>');
});

test.each([
  ['no options', undefined, '<default_audience>'],
  ['options without an audience key', { scope: '<scope>' }, '<default_audience>'],
  ['an audience', { audience: '<call_audience>' }, '<call_audience>'],
  ['audience: undefined', { audience: undefined }, undefined],
  ['audience: null', { audience: null }, undefined],
])('resolveAudienceOption - %s', (_, options, expected) => {
  expect(resolveAudienceOption(options as { audience?: string | null } | undefined, '<default_audience>')).toBe(
    expected
  );
});

test('resolveAudienceOption - returns undefined when neither the call nor the default has an audience', () => {
  expect(resolveAudienceOption(undefined, undefined)).toBeUndefined();
  expect(resolveAudienceOption({}, undefined)).toBeUndefined();
});

test.each([
  ['a value', '<audience>', '<audience>'],
  ['an empty string', '', undefined],
  ['null', null, undefined],
  ['undefined', undefined, undefined],
])('normalizeAudience - %s', (_, audience, expected) => {
  expect(normalizeAudience(audience)).toBe(expected);
});

test('resolveAudienceOption - an empty audience in the call means no audience, not the default', () => {
  expect(resolveAudienceOption({ audience: '' }, '<default_audience>')).toBeUndefined();
});

test('resolveAudienceOption - an empty default means no audience', () => {
  expect(resolveAudienceOption(undefined, '')).toBeUndefined();
  expect(resolveAudienceOption({}, '')).toBeUndefined();
});

test('resolveAudience - an empty audience in the call or on the client means no audience', () => {
  expect(resolveAudience({ audience: '<client_audience>' }, { audience: '' })).toBeUndefined();
  expect(resolveAudience({ audience: '' }, undefined)).toBeUndefined();
});

test('normalizeNullParams - keeps empty values, including an empty audience, so they are still sent', () => {
  const normalized = normalizeNullParams({ audience: '', scope: '', prompt: '' } as AuthorizationParameters);

  expect(normalized).toStrictEqual({ audience: '', scope: '', prompt: '' });
});

test('compareScopes - splits on any whitespace and ignores duplicates', () => {
  expect(compareScopes('a\tb  c', 'c\nb')).toBe(true);
  expect(compareScopes('a b', 'a a b')).toBe(true);
});

test.each([
  ['the same scopes in another order', 'a b', 'b a', true],
  ['the same scopes with a duplicate', 'a b b', 'a b', true],
  ['more scopes', 'a b c', 'a b', false],
  ['fewer scopes', 'a', 'a b', false],
  ['an empty side', '', 'a', false],
  ['two undefined sides', undefined, undefined, true],
])('compareScopes - strict: %s', (_, scopes, requiredScopes, expected) => {
  expect(compareScopes(scopes, requiredScopes, { strict: true })).toBe(expected);
});

test.each([
  ['both', 'openid profile', 'read write', 'openid profile read write'],
  ['without duplicates, keeping first-seen order', 'b a', 'a c b', 'b a c'],
  ['a missing first side', undefined, 'a', 'a'],
  ['a missing second side', 'a  b', undefined, 'a b'],
  ['two missing sides', undefined, undefined, ''],
])('mergeScopes - merges %s', (_, scopes1, scopes2, expected) => {
  expect(mergeScopes(scopes1, scopes2)).toBe(expected);
});

test('cacheKeyScope - is the requested scope, else the granted scope', () => {
  expect(cacheKeyScope({ scope: 'a', requestedScope: 'a b' })).toBe('a b');
  expect(cacheKeyScope({ scope: 'a' })).toBe('a');
  expect(cacheKeyScope({ scope: undefined })).toBeUndefined();
});

describe('audienceLabel', () => {
  test.each([
    ['an audience', 'https://api.example.com', 'https://api.example.com'],
    ['undefined', undefined, DEFAULT_AUDIENCE_LABEL],
    ['null', null, DEFAULT_AUDIENCE_LABEL],
    ["''", '', DEFAULT_AUDIENCE_LABEL],
  ])('%s', (_, audience, expected) => {
    expect(audienceLabel(audience)).toBe(expected);
  });

  test('the label of no audience is "default"', () => {
    expect(DEFAULT_AUDIENCE_LABEL).toBe('default');
  });
});
