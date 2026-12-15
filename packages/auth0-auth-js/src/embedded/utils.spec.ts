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
      'action:identify:phone:v1',
      'action:identify:username:v1',
      'action:verify:password:v1',
      'action:verify:recovery-code:v1',
    ])('%s is parsed to itself', (action) => {
      expect(parseNextAction({ action })).toEqual({ action });
    });

    test('fields the SDK does not model are ignored, so the server can add them', () => {
      expect(parseNextAction({ action: 'action:verify:password:v1', hint: 'future field' })).toEqual({
        action: 'action:verify:password:v1',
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

  describe('action:challenge:phone:v1', () => {
    test('is parsed to camelCase', () => {
      expect(
        parseNextAction({
          action: 'action:challenge:phone:v1',
          index: 2,
          identifier: '+1******89',
          delivery_methods: ['text', 'voice'],
        })
      ).toEqual({
        action: 'action:challenge:phone:v1',
        index: 2,
        identifier: '+1******89',
        deliveryMethods: ['text', 'voice'],
      });
    });

    test('drops a delivery method the SDK does not know and non-string entries', () => {
      expect(
        parseNextAction({
          action: 'action:challenge:phone:v1',
          index: 0,
          identifier: 'x',
          delivery_methods: ['text', 'whatsapp', 7, null],
        })
      ).toEqual({ action: 'action:challenge:phone:v1', index: 0, identifier: 'x', deliveryMethods: ['text'] });
    });

    test.each([
      ['no delivery_methods', { index: 0, identifier: 'x' }],
      ['delivery_methods not an array', { index: 0, identifier: 'x', delivery_methods: 'text' }],
      ['no index', { identifier: 'x', delivery_methods: ['text'] }],
      ['no identifier', { index: 0, delivery_methods: ['text'] }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(parseNextAction({ action: 'action:challenge:phone:v1', ...fields })).toEqual(
        unknown('action:challenge:phone:v1')
      );
    });
  });

  describe('action:challenge:push:v1', () => {
    test('is parsed', () => {
      expect(parseNextAction({ action: 'action:challenge:push:v1', index: 1, name: "Jane's phone" })).toEqual({
        action: 'action:challenge:push:v1',
        index: 1,
        name: "Jane's phone",
      });
    });

    test.each([
      ['no name', { index: 1 }],
      ['no index', { name: 'n' }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(parseNextAction({ action: 'action:challenge:push:v1', ...fields })).toEqual(
        unknown('action:challenge:push:v1')
      );
    });
  });

  describe('action:verify:otp:v1', () => {
    test.each(['email', 'sms', 'voice', 'totp'])('channel %s is parsed', (channel) => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', channel })).toEqual({
        action: 'action:verify:otp:v1',
        channel,
      });
    });

    test('keeps the identifier when present', () => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', channel: 'sms', identifier: '+1******89' })).toEqual({
        action: 'action:verify:otp:v1',
        channel: 'sms',
        identifier: '+1******89',
      });
    });

    test.each([
      ['no channel', {}],
      ['a channel the SDK does not model', { channel: 'whatsapp' }],
      ['a non-string channel', { channel: 1 }],
      ['a non-string identifier', { channel: 'sms', identifier: 1 }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(parseNextAction({ action: 'action:verify:otp:v1', ...fields })).toEqual(unknown('action:verify:otp:v1'));
    });
  });

  describe('action:verify:passkey:v1', () => {
    const options = { challenge: 'Y2hhbGxlbmdl', timeout: 60000, userVerification: 'preferred', rpId: 'login.example.com' };

    test('is parsed to authnParamsPublicKey', () => {
      expect(parseNextAction({ action: 'action:verify:passkey:v1', authn_params_public_key: options })).toEqual({
        action: 'action:verify:passkey:v1',
        authnParamsPublicKey: options,
      });
    });

    test('keeps hints and allowCredentials, and drops items that are not text or objects', () => {
      expect(
        parseNextAction({
          action: 'action:verify:passkey:v1',
          authn_params_public_key: {
            ...options,
            hints: ['client-device', 3, 'hybrid'],
            allowCredentials: [{ id: 'abc', type: 'public-key' }, 'x', null],
          },
        })
      ).toEqual({
        action: 'action:verify:passkey:v1',
        authnParamsPublicKey: {
          ...options,
          hints: ['client-device', 'hybrid'],
          allowCredentials: [{ id: 'abc', type: 'public-key' }],
        },
      });
    });

    test('leaves out the optional fields that are absent, and fields it does not know', () => {
      expect(
        parseNextAction({
          action: 'action:verify:passkey:v1',
          authn_params_public_key: { challenge: 'c', rpId: 'r', somethingNew: true },
        })
      ).toEqual({ action: 'action:verify:passkey:v1', authnParamsPublicKey: { challenge: 'c', rpId: 'r' } });
    });

    test.each([
      ['no options', undefined],
      ['options that are not an object', 'x'],
      ['no challenge', { ...options, challenge: undefined }],
      ['no rpId', { ...options, rpId: undefined }],
      ['a timeout that is not a number', { ...options, timeout: '60000' }],
      ['a negative timeout', { ...options, timeout: -1 }],
      ['a userVerification that is not text', { ...options, userVerification: 1 }],
      ['hints that are not a list', { ...options, hints: 'client-device' }],
      ['allowCredentials that are not a list', { ...options, allowCredentials: {} }],
    ])('%s becomes unknown', (_name, params) => {
      expect(parseNextAction({ action: 'action:verify:passkey:v1', authn_params_public_key: params })).toEqual(
        unknown('action:verify:passkey:v1')
      );
    });
  });

  describe('action:verify:oob:v1', () => {
    test('is parsed to pollInMs', () => {
      expect(parseNextAction({ action: 'action:verify:oob:v1', poll_in_ms: 2000 })).toEqual({
        action: 'action:verify:oob:v1',
        pollInMs: 2000,
      });
    });

    test.each([['missing', undefined], ['a string', '2000'], ['negative', -1]])('poll_in_ms %s becomes unknown', (_n, v) => {
      expect(parseNextAction({ action: 'action:verify:oob:v1', poll_in_ms: v })).toEqual(
        unknown('action:verify:oob:v1')
      );
    });
  });

  describe('action:confirm:recovery-code:v1', () => {
    test('is parsed to newCode', () => {
      expect(parseNextAction({ action: 'action:confirm:recovery-code:v1', new_code: 'ABCD-1234' })).toEqual({
        action: 'action:confirm:recovery-code:v1',
        newCode: 'ABCD-1234',
      });
    });

    test('a missing new_code becomes unknown', () => {
      expect(parseNextAction({ action: 'action:confirm:recovery-code:v1' })).toEqual(
        unknown('action:confirm:recovery-code:v1')
      );
    });
  });

  describe('action:signup:v1', () => {
    const signup = (fields: Record<string, unknown>) => parseNextAction({ action: 'action:signup:v1', ...fields });

    test('turns the identifier map into an ordered list', () => {
      expect(
        signup({ identifiers: { phone_number: { required: false }, email: { required: true } } })
      ).toEqual({
        action: 'action:signup:v1',
        identifiers: [
          { type: 'email', required: true },
          { type: 'phone', required: false },
        ],
      });
    });

    test('accepts a single identifier', () => {
      expect(signup({ identifiers: { phone_number: { required: true } } })).toEqual({
        action: 'action:signup:v1',
        identifiers: [{ type: 'phone', required: true }],
      });
    });

    test('accepts no identifiers at all', () => {
      expect(signup({ identifiers: {} })).toEqual({ action: 'action:signup:v1', identifiers: [] });
    });

    test('reads the password requirement', () => {
      expect(
        signup({
          identifiers: { email: { required: true } },
          authentication_methods: { password: { required: true }, passkey: { required: false } },
        })
      ).toEqual({
        action: 'action:signup:v1',
        identifiers: [{ type: 'email', required: true }],
        authenticationMethods: { password: { required: true } },
      });
    });

    test('leaves authenticationMethods out when there is no password entry', () => {
      expect(
        signup({ identifiers: { email: { required: true } }, authentication_methods: { passkey: { required: false } } })
      ).toEqual({ action: 'action:signup:v1', identifiers: [{ type: 'email', required: true }] });
    });

    test.each([
      ['no identifiers', {}],
      ['identifiers not an object', { identifiers: [] }],
      ['an identifier entry that is not an object', { identifiers: { email: true } }],
      ['an identifier entry without a boolean required', { identifiers: { email: { required: 'yes' } } }],
      ['authentication_methods not an object', { identifiers: {}, authentication_methods: 'password' }],
      ['a password entry without a boolean required', { identifiers: {}, authentication_methods: { password: {} } }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(signup(fields)).toEqual(unknown('action:signup:v1'));
    });
  });

  describe('action:signup:confirm:v1', () => {
    const confirm = (fields: Record<string, unknown>) =>
      parseNextAction({ action: 'action:signup:confirm:v1', ...fields });

    test('without password options is parsed to itself', () => {
      expect(confirm({})).toEqual({ action: 'action:signup:confirm:v1' });
    });

    test('reads the password policy', () => {
      expect(
        confirm({ password_complexity_options: { min_length: 8, character_types: ['lowercase', 'number'] } })
      ).toEqual({
        action: 'action:signup:confirm:v1',
        passwordComplexity: { minLength: 8, characterTypes: ['lowercase', 'number'] },
      });
    });

    test('defaults characterTypes to an empty list and drops non-strings', () => {
      expect(confirm({ password_complexity_options: { min_length: 6 } })).toEqual({
        action: 'action:signup:confirm:v1',
        passwordComplexity: { minLength: 6, characterTypes: [] },
      });
      expect(confirm({ password_complexity_options: { min_length: 6, character_types: ['special', 3] } })).toEqual({
        action: 'action:signup:confirm:v1',
        passwordComplexity: { minLength: 6, characterTypes: ['special'] },
      });
    });

    test.each([
      ['options that are not an object', { password_complexity_options: 8 }],
      ['no min_length', { password_complexity_options: { character_types: [] } }],
      ['a zero min_length', { password_complexity_options: { min_length: 0 } }],
      ['a fractional min_length', { password_complexity_options: { min_length: 1.5 } }],
      ['character_types that is not an array', { password_complexity_options: { min_length: 8, character_types: 'a' } }],
    ])('%s becomes unknown', (_name, fields) => {
      expect(confirm(fields)).toEqual(unknown('action:signup:confirm:v1'));
    });
  });

  describe('anything else', () => {
    test('an action this SDK does not model keeps its name', () => {
      expect(parseNextAction({ action: 'action:enroll:push:v1', apple_app_link: 'x' })).toEqual(
        unknown('action:enroll:push:v1')
      );
    });

    test('a name that is a property of Object.prototype is not looked up as an action', () => {
      expect(parseNextAction({ action: 'constructor' })).toEqual(unknown('constructor'));
      expect(parseNextAction({ action: '__proto__' })).toEqual(unknown('__proto__'));
    });

    test.each([
      ['null', null],
      ['a string', 'action:verify:password:v1'],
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
    next: [{ action: 'action:verify:password:v1' }, { action: 'action:something:new:v1' }],
  };

  test('reads the session and parses every next item, keeping unknown ones in place', () => {
    expect(parseInsufficientAuthorization(body)).toEqual({
      authSession: 'session-2',
      next: [{ action: 'action:verify:password:v1' }, unknown('action:something:new:v1')],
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
