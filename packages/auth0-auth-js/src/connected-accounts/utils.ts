import * as client from 'openid-client';
import type {
  ConnectedAccount,
  ConnectedAccountApiResponse,
  ListConnectedAccountsApiResponse,
} from './types.js';
import { ConnectedAccountsListError, type ConnectedAccountsApiErrorResponse } from './errors.js';
import { filterSensitiveHeaders } from '../utils.js';

export type ErrorClass = new (message: string, cause?: ConnectedAccountsApiErrorResponse, originalError?: unknown) => Error;

// The most pages `list()` follows. `next` is controlled by the server: a server that never ends the pagination would
// otherwise keep the request, and the list it builds, growing.
export const MAX_LIST_PAGES = 100;

export function toConnectedAccount(account: ConnectedAccountApiResponse): ConnectedAccount {
  return {
    id: account.id,
    connection: account.connection,
    accessType: account.access_type,
    scopes: account.scopes,
    createdAt: account.created_at,
    expiresAt: account.expires_at,
    orgId: account.org_id,
  };
}

/**
 * Reads the problem details (RFC 9457) and the HTTP metadata of an error response.
 */
export async function readErrorResponse(response: Response): Promise<ConnectedAccountsApiErrorResponse> {
  const cause: ConnectedAccountsApiErrorResponse = {
    statusCode: response.status,
    headers: filterSensitiveHeaders(response.headers),
  };

  let body: string;
  try {
    body = await response.clone().text();
  } catch {
    // The connection dropped, or the request was aborted, while the body was read: the status and headers still say
    // what happened, and the error stays the one of the call.
    return cause;
  }
  cause.body = body;

  try {
    const parsed: unknown = JSON.parse(body);
    if (typeof parsed === 'object' && parsed !== null) {
      const { type, title, detail, status, validation_errors } = parsed as ConnectedAccountsApiErrorResponse;
      return { ...cause, type, title, detail, status, validation_errors };
    }
  } catch {
    // Not JSON: keep the status, headers and body.
  }
  return cause;
}

/**
 * Reads a page of `list()`. What the caller relies on is checked: every account has an `id` and a `connection`, so a
 * response of another shape is an error, not a list of accounts that are `undefined` inside.
 */
export async function readListResponse(response: Response): Promise<ListConnectedAccountsApiResponse> {
  const unexpected = (originalError?: unknown) =>
    new ConnectedAccountsListError(
      'Auth0 returned an unexpected response when listing the connected accounts.',
      undefined,
      originalError
    );

  let body: unknown;
  try {
    body = await response.json();
  } catch (e) {
    throw unexpected(e);
  }

  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw unexpected();
  }

  const { accounts, next } = body as { accounts?: unknown; next?: unknown };
  if (accounts !== undefined && !Array.isArray(accounts)) {
    throw unexpected();
  }
  for (const account of accounts ?? []) {
    if (
      typeof account !== 'object' ||
      account === null ||
      typeof (account as { id?: unknown }).id !== 'string' ||
      typeof (account as { connection?: unknown }).connection !== 'string'
    ) {
      throw unexpected();
    }
  }
  // An empty or null `next` ends the pagination, as an absent one does.
  if (next !== undefined && next !== null && typeof next !== 'string') {
    throw unexpected();
  }

  return body as ListConnectedAccountsApiResponse;
}

/**
 * Builds the error of a request that failed before an error response of the API could be read.
 *
 * - A response with a `WWW-Authenticate` challenge (an invalid or expired token, a missing scope, a DPoP nonce) is
 *   thrown by `openid-client` as a `WWWAuthenticateChallengeError`. It still carries the response, so the problem
 *   details of the body are read from it, next to the `error` of the challenge.
 * - Anything else (an aborted request, a timeout, a network failure, an access token that is not usable) has no
 *   response: its name and message are kept on `cause`, and the error itself is kept as `originalError`.
 */
export async function toConnectedAccountsError(
  e: unknown,
  ErrorClass: ErrorClass,
  failureMessage: string
): Promise<Error> {
  if (e instanceof client.WWWAuthenticateChallengeError) {
    const parameters = e.cause.find((challenge) => challenge.parameters.error)?.parameters ?? e.cause[0]?.parameters;
    const details = await readErrorResponse(e.response);
    return new ErrorClass(details.detail || details.title || parameters?.error_description || failureMessage, {
      ...details,
      error: parameters?.error,
      error_description: parameters?.error_description,
    });
  }

  const original = e instanceof Error ? e : undefined;
  const message = original?.message || failureMessage;
  return new ErrorClass(message, { error: original?.name ?? 'unknown_error', error_description: message }, e);
}
