import type { AuthorizationParameters } from './types.js';

export const DEFAULT_SCOPES = 'openid profile email offline_access';

/**
 * Resolves the audience that the authorize request carries. The request spreads the call's
 * `authorizationParams` over the client's, so an `audience` key in the call wins, also when it is
 * `undefined` or `null`, which mean no audience.
 *
 * @param clientParams The `authorizationParams` of the client
 * @param callParams The `authorizationParams` of the call
 * @returns The audience of the request, or `undefined` when it has none.
 */
export const resolveAudience = (
  clientParams: AuthorizationParameters | undefined,
  callParams: AuthorizationParameters | undefined
): string | undefined => {
  const audience = callParams && 'audience' in callParams ? callParams.audience : clientParams?.audience;
  return audience ?? undefined;
};

/**
 * Turns each `null` in the `authorizationParams` of a call into `undefined`, keeping the key. A `null`
 * means no value, like `undefined`, but `auth0-auth-js` before the fix for it sends `null` as the text
 * `"null"`. Keeping the key matters: the key in the call removes the client's value from the request,
 * which is what `resolveAudience` stores, so the call's `null` must not bring the client's value back.
 *
 * The result is a plain object with only the own enumerable keys of `params`, which are the keys the
 * request carries. Pass that same object to the request and to `resolveAudience`, so they agree.
 *
 * @param params The `authorizationParams` of a call
 * @returns The parameters without `null` values.
 */
export const normalizeNullParams = (
  params: AuthorizationParameters | undefined
): AuthorizationParameters | undefined => {
  if (!params) {
    return params;
  }

  return Object.fromEntries(Object.entries(params).map(([key, value]) => [key, value === null ? undefined : value]));
};

/**
 * Ensures that the "openid" scope is always included in the scope string.
 *
 * @param scope - The scope provided by the user (optional)
 * @returns A scope string that includes "openid" if it was not already present.
 */
export const ensureOpenIdScope = (scope?: string) => {
  const normalizedScope = scope?.trim();
  if (!normalizedScope) {
    return DEFAULT_SCOPES;
  }

  const scopes = normalizedScope.split(/\s+/);
  if (!scopes.includes('openid')) {
    scopes.unshift('openid');
  }

  return scopes.join(' ');
};

/**
 * Returns the SHA-256 digest, hex encoded, of an anonymous session token. A login transaction stores
 * this digest instead of the token, so it holds no credential for the anonymous identity.
 *
 * @param sessionToken The anonymous session token
 * @returns The digest, as 64 hex characters.
 */
export const digestAnonymousSessionToken = async (sessionToken: string): Promise<string> => {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sessionToken));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
};

/**
 * Compares two sets of scopes to determine if all required scopes are present in the provided scopes.
 * @param scopes Scopes to compare
 * @param requiredScopes Scopes required to be present in the scopes
 * @returns True if all required scopes are present in the scopes, false otherwise
 */
export const compareScopes = (scopes: string | undefined, requiredScopes: string | undefined) => {
  // When the scopes and requiredScopes are exactly the same, return true
  // This handles cases where both are empty or undefined or both are the same string
  if (scopes === requiredScopes) {
    return true;
  }

  if (!scopes || !requiredScopes) {
    return false;
  }

  const scopesSet = new Set(scopes.trim().split(' ').filter(Boolean));
  const requiredScopesArray = requiredScopes.trim().split(' ').filter(Boolean);

  return requiredScopesArray.every((scope) => scopesSet.has(scope));
};

// The shape of a `state` from `crypto.randomUUID()`, the only `state` the SDK generates for a transaction.
const GENERATED_STATE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The length of a `state` the SDK generates for a transaction. */
export const GENERATED_STATE_LENGTH = 36;

/** Whether `value` has the shape of a `state` the SDK generates for a transaction. */
export const isGeneratedState = (value: string): boolean => GENERATED_STATE.test(value);
