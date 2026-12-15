import { describe, expect, test } from 'vitest';
import { EmbeddedAuthorizeError } from './errors.js';

describe('EmbeddedAuthorizeError', () => {
  test('carries the details it is built from', () => {
    const headers = new Headers({ 'retry-after': '30' });
    const error = new EmbeddedAuthorizeError('Embedded authorization failed: access_denied (denied).', {
      error: 'access_denied',
      reason: 'denied',
      statusCode: 403,
      headers,
      customErrorCode: 'BLOCKED',
      customErrorMessage: 'Not today',
      isRetryable: false,
    });

    expect(error).toBeInstanceOf(Error);
    expect(error).toBeInstanceOf(EmbeddedAuthorizeError);
    expect(error.name).toBe('EmbeddedAuthorizeError');
    expect(error.code).toBe('embedded_authorize_error');
    expect(error.message).toBe('Embedded authorization failed: access_denied (denied).');
    expect(error.error).toBe('access_denied');
    expect(error.reason).toBe('denied');
    expect(error.statusCode).toBe(403);
    expect(error.headers).toBe(headers);
    expect(error.customErrorCode).toBe('BLOCKED');
    expect(error.customErrorMessage).toBe('Not today');
    expect(error.isRetryable).toBe(false);
  });

  test('cause is a snapshot of the two server fields and nothing else', () => {
    const error = new EmbeddedAuthorizeError('m', {
      error: 'invalid_request',
      reason: 'bad',
      statusCode: 400,
      headers: new Headers({ 'x-request-id': 'r1' }),
      isRetryable: false,
    });

    expect(error.cause).toEqual({ error: 'invalid_request', error_description: 'bad' });
  });

  test('cause has an empty description when the server sent none', () => {
    const error = new EmbeddedAuthorizeError('m', { error: 'network_error', isRetryable: true });

    expect(error.cause).toEqual({ error: 'network_error', error_description: '' });
    expect(error.reason).toBeUndefined();
    expect(error.statusCode).toBeUndefined();
    expect(error.headers).toBeUndefined();
    expect(error.isRetryable).toBe(true);
  });

  test('does not keep the raw response body', () => {
    const error = new EmbeddedAuthorizeError('m', { error: 'e', isRetryable: false });

    expect(error).not.toHaveProperty('body');
  });
});
