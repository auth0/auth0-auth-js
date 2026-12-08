import { describe, expect, test } from 'vitest';
import {
  parseAuthorizationCode,
  parseErrorBody,
  parseInsufficientAuthorization,
  parseJson,
  parseNextAction,
} from './utils.js';

const unknown = (rawAction: string) => ({ action: 'unknown', rawAction });

describe('parseNextAction', () => {
  describe('actions without fields', () => {
    test.each([
      'action:identify:email:v1',
      'action:identify:username:v1',
      'action:verify:password:v1',
    ])('%s is parsed to itself', (action) => {
      expect(parseNextAction({ action })).toEqual({ action });
    });

    test('fields the SDK does not model are ignored, so the server can add them', () => {
      expect(parseNextAction({ action: 'action:identify:email:v1', hint: 'future field' })).toEqual({
        action: 'action:identify:email:v1',
      });
    });
  });

  describe('action:challenge:email:v1', () => {
    test('is parsed', () => {
      expect(parseNextAction({ action: 'action:challenge:email:v1', index: 0, identifier: 'j***@example.com' })).toEqual({
        action: 'action:challenge:email:v1',
        index: 0,
        identifier: 'j***@example.com',
      });
    });

    test.each([
      ['no index', { identifier: 'a' }],
      ['negative index', { index: -1, identifier: 'a' }],
      ['fractional index', { index: 1.5, identifier: 'a' }],
      ['string index', { index: '1', identifier: 'a' }],
      ['no identifier', { index: 0 }],
      ['non-string identifier', { index: 0, identifier: 5 }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(parseNextAction({ action: 'action:challenge:email:v1', ...fields })).toEqual(
        unknown('action:challenge:email:v1')
      );
    });
  });

  describe('action:verify:otp:v1', () => {
    test.each(['email'])('channel %s is parsed', (channel) => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', channel })).toEqual({
        action: 'action:verify:otp:v1',
        channel,
      });
    });

    test('keeps the identifier when present', () => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', channel: 'email', identifier: 'j***@example.com' })).toEqual({
        action: 'action:verify:otp:v1',
        channel: 'email',
        identifier: 'j***@example.com',
      });
    });

    test.each([
      ['no channel', {}],
      ['a channel the SDK does not model', { channel: 'whatsapp' }],
      ['a non-string channel', { channel: 1 }],
      ['a non-string identifier', { channel: 'email', identifier: 1 }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', ...fields })).toEqual(unknown('action:verify:otp:v1'));
    });
  });

  describe('anything else', () => {
    test('an action this SDK does not model keeps its name', () => {
      expect(parseNextAction({ action: 'action:future:thing:v1', hint: 'x' })).toEqual(
        unknown('action:future:thing:v1')
      );
    });

    test('a name that is a property of Object.prototype is not looked up as an action', () => {
      expect(parseNextAction({ action: 'constructor' })).toEqual(unknown('constructor'));
      expect(parseNextAction({ action: '__proto__' })).toEqual(unknown('__proto__'));
    });

    test.each([
      ['null', null],
      ['a string', 'action:identify:email:v1'],
      ['an array', []],
      ['an object with no action', {}],
      ['an object with a non-string action', { action: 7 }],
    ])('%s becomes unknown with an empty rawAction', (_name, raw) => {
      expect(parseNextAction(raw)).toEqual(unknown(''));
    });
  });
});

describe('parseInsufficientAuthorization', () => {
  const body = {
    error: 'insufficient_authorization',
    auth_session: 'session-2',
    next: [{ action: 'action:identify:email:v1' }, { action: 'action:something:new:v1' }],
  };

  test('reads the session and parses every next item, keeping unknown ones in place', () => {
    expect(parseInsufficientAuthorization(body)).toEqual({
      authSession: 'session-2',
      next: [{ action: 'action:identify:email:v1' }, unknown('action:something:new:v1')],
    });
  });

  test('reads the reason', () => {
    expect(parseInsufficientAuthorization({ ...body, error_description: 'invalid_code' })).toMatchObject({
      reason: 'invalid_code',
    });
  });

  test('ignores an empty or non-string reason', () => {
    expect(parseInsufficientAuthorization({ ...body, error_description: '' })).not.toHaveProperty('reason');
    expect(parseInsufficientAuthorization({ ...body, error_description: 5 })).not.toHaveProperty('reason');
  });

  test.each([
    ['not an object', 'text'],
    ['null', null],
    ['no auth_session', { ...body, auth_session: undefined }],
    ['an empty auth_session', { ...body, auth_session: '' }],
    ['a non-string auth_session', { ...body, auth_session: 3 }],
    ['no next', { ...body, next: undefined }],
    ['next that is not an array', { ...body, next: {} }],
    ['an empty next', { ...body, next: [] }],
  ])('returns undefined for %s', (_name, value) => {
    expect(parseInsufficientAuthorization(value)).toBeUndefined();
  });
});

describe('parseJson', () => {
  test('parses valid JSON', () => {
    expect(parseJson('{"a":1}')).toEqual({ a: 1 });
  });

  test('returns undefined for anything else', () => {
    expect(parseJson('Not Found')).toBeUndefined();
    expect(parseJson('')).toBeUndefined();
  });
});

describe('parseErrorBody', () => {
  test('reads error, description and the custom fields', () => {
    expect(
      parseErrorBody({
        error: 'access_denied',
        error_description: 'denied',
        custom_error_code: 'BLOCKED',
        custom_error_message: 'Not today',
        auth_session: 'must-not-be-read',
      })
    ).toEqual({
      error: 'access_denied',
      errorDescription: 'denied',
      customErrorCode: 'BLOCKED',
      customErrorMessage: 'Not today',
    });
  });

  test('keeps only the error when the rest is missing or the wrong type', () => {
    expect(parseErrorBody({ error: 'invalid_request', error_description: 1, custom_error_code: 2 })).toEqual({
      error: 'invalid_request',
    });
  });

  test.each([['null', null], ['a string', 'x'], ['an array', []], ['no error', {}], ['a non-string error', { error: 1 }]])(
    'returns undefined for %s',
    (_name, value) => {
      expect(parseErrorBody(value)).toBeUndefined();
    }
  );
});

describe('parseAuthorizationCode', () => {
  test('reads the code', () => {
    expect(parseAuthorizationCode({ authorization_code: 'abc' })).toBe('abc');
  });

  test.each([['null', null], ['no code', {}], ['an empty code', { authorization_code: '' }], ['a non-string code', { authorization_code: 1 }]])(
    'returns undefined for %s',
    (_name, value) => {
      expect(parseAuthorizationCode(value)).toBeUndefined();
    }
  );
});
