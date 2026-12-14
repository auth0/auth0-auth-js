import { describe, expect, test } from 'vitest';
import { SessionExpiredError, TokenExchangeErrorCode } from './errors.js';

describe('SessionExpiredError', () => {
  test('sets name, code, and default message', () => {
    const error = new SessionExpiredError();

    expect(error.name).toBe('SessionExpiredError');
    expect(error.code).toBe('session_expired');
    expect(error.message.length).toBeGreaterThan(0);
  });

  test('accepts a custom message', () => {
    const error = new SessionExpiredError('ceiling reached');

    expect(error.message).toBe('ceiling reached');
    expect(error.code).toBe('session_expired');
  });
});

describe('TokenExchangeErrorCode', () => {
  test('exposes the Session Transfer Token codes', () => {
    expect(TokenExchangeErrorCode.ACTOR_UNAVAILABLE).toBe('actor_unavailable');
    expect(TokenExchangeErrorCode.SETACTOR_REQUIRED).toBe('setactor_required');
    expect(TokenExchangeErrorCode.SESSION_TRANSFER_DISABLED).toBe('session_transfer_disabled');
  });
});
