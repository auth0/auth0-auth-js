import { EmbeddedAuthorizeError } from '@auth0/auth0-server-js';
import type { EmbeddedResult } from '@auth0/auth0-server-js';

/**
 * One line per step, so you can follow a login in the terminal: which step ran, and what Auth0 answered (the
 * actions it offers next and the `reason`, or that the user is authenticated).
 *
 * It never logs what the user typed, an `auth_session` or a code. What Auth0 sent is written as JSON, so a
 * control character in it cannot forge a log line.
 */
export function logStep(step: string, result: EmbeddedResult) {
  if (result.status === 'authenticated') {
    console.log(`[embedded] ${step} -> authenticated`);
    return;
  }

  const next = result.next.map((item) => (item.action === 'unknown' ? `unknown:${item.rawAction}` : item.action));
  console.log(`[embedded] ${step} -> next`, JSON.stringify({ next, ...(result.reason && { reason: result.reason }) }));
}

/**
 * Logs why a step failed. For an `EmbeddedAuthorizeError` it writes the fields Auth0 sent (`error`, `reason`,
 * `statusCode`) and `isRetryable`, which is what you need to find a tenant or application setting that is off
 * (for example `feature_disabled`, or `unauthorized_client`). Any other error is written in full, with its stack.
 */
export function logError(step: string, error: unknown) {
  if (error instanceof EmbeddedAuthorizeError) {
    console.error(
      `[embedded] ${step} failed`,
      JSON.stringify({ error: error.error, reason: error.reason, statusCode: error.statusCode, isRetryable: error.isRetryable })
    );
    return;
  }

  console.error(`[embedded] ${step} failed`, error);
}
