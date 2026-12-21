import type { AuthorizationParameters } from './types.js';

export const DEFAULT_SCOPES = 'openid profile email offline_access';

/**
 * The one definition of "no audience" for the audience a token is stored under: `undefined`, `null` and the empty
 * string all mean no audience, so the token is stored under the synthetic `'default'` key. What is sent is unchanged:
 * auth-js sends an empty `audience` on the authorize and CIBA requests, and drops it everywhere else.
 *
 * @param audience An audience as passed by a caller or configured on the client. Anything other than a non-empty string,
 * such as an untyped `authParams.audience`, means no audience.
 * @returns The audience, or `undefined` when it means no audience.
 */
export const normalizeAudience = (audience: unknown): string | undefined =>
  typeof audience === 'string' && audience !== '' ? audience : undefined;

/**
 * The key a token is stored under when it has no audience. It is only a cache key: it is never sent to Auth0.
 */
export const DEFAULT_AUDIENCE_LABEL = 'default';

/**
 * The audience label a token is stored under: the audience when there is one, else {@link DEFAULT_AUDIENCE_LABEL}.
 * `undefined`, `null` and `''` all mean no audience (see {@link normalizeAudience}). Every login and refresh stores
 * its token under this label, so they agree on the key.
 *
 * @param audience The audience of the call, as resolved by {@link resolveAudience} or {@link resolveAudienceOption}
 * @returns The label to store the token under.
 */
export const audienceLabel = (audience: string | null | undefined): string =>
  normalizeAudience(audience) ?? DEFAULT_AUDIENCE_LABEL;

/**
 * Resolves the audience that the authorize request carries. The request spreads the call's
 * `authorizationParams` over the client's, so an `audience` key in the call wins, also when it is
 * `undefined`, `null` or `''`, which mean no audience.
 *
 * @param clientParams The `authorizationParams` of the client
 * @param callParams The `authorizationParams` of the call
 * @returns The audience of the request, or `undefined` when it has none.
 */
export const resolveAudience = (
  clientParams: AuthorizationParameters | undefined,
  callParams: AuthorizationParameters | undefined
): string | undefined => resolveAudienceOption(callParams, clientParams?.audience);

/**
 * Resolves the audience of a call that takes it as a top-level `audience` option, by the same rule as
 * {@link resolveAudience}: an `audience` key in the call wins over the default, also when it is `undefined`, `null`
 * or `''`, which mean no audience (see {@link normalizeAudience}). Only a call without the key gets the default.
 *
 * @param options The options of the call, or the `authorizationParams` of the call.
 * @param defaultAudience The audience to use when the call has no `audience` key.
 * @returns The audience of the call, or `undefined` when it has none.
 */
export const resolveAudienceOption = (
  options: { audience?: string | null } | undefined,
  defaultAudience: string | undefined
): string | undefined =>
  normalizeAudience(options && 'audience' in options ? options.audience : defaultAudience);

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
 * Normalizes a domain for comparison: the host, lowercased, without a scheme, and with the path only when `keepPath`
 * is set (`keepDomainPath`, for an issuer that is not at the root of its host).
 *
 * @param value A domain, with or without `http://` or `https://`
 * @param keepPath Whether to keep the path of a URL
 * @returns The host, lowercased, followed by the path when it is kept.
 * @throws {TypeError} When the value is not a valid host.
 */
export const normalizeDomain = (value: string, keepPath = false): string => {
  const trimmed = value.trim();
  const parsed = /^https?:\/\//i.test(trimmed) ? new URL(trimmed) : new URL(`https://${trimmed}`);
  const path = keepPath && parsed.pathname !== '/' ? parsed.pathname : '';
  return `${parsed.host.toLowerCase()}${path}`;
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
 * Splits a space-separated scope string into its scopes, on any whitespace.
 */
export const splitScopes = (scope: string | undefined): string[] => (scope ? scope.trim().split(/\s+/).filter(Boolean) : []);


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
 * Order and duplicates do not matter.
 * @param scopes Scopes to compare
 * @param requiredScopes Scopes required to be present in the scopes
 * @param options.strict When true, `scopes` must also hold no other scope: the two sets are equal.
 * @returns True if all required scopes are present in the scopes, false otherwise
 */
export const compareScopes = (
  scopes: string | undefined,
  requiredScopes: string | undefined,
  options: { strict?: boolean } = {}
) => {
  // When the scopes and requiredScopes are exactly the same, return true
  // This handles cases where both are empty or undefined or both are the same string
  if (scopes === requiredScopes) {
    return true;
  }

  if (!scopes || !requiredScopes) {
    return false;
  }

  const scopesSet = new Set(splitScopes(scopes));
  const requiredScopesSet = new Set(splitScopes(requiredScopes));
  const hasAllRequiredScopes = [...requiredScopesSet].every((scope) => scopesSet.has(scope));

  return options.strict ? hasAllRequiredScopes && scopesSet.size === requiredScopesSet.size : hasAllRequiredScopes;
};

/**
 * Merges two space-separated scope strings into one, without duplicates. The scopes keep the order in
 * which they first appear; they are not sorted.
 * @returns The merged scope, or an empty string when both are empty.
 */
export const mergeScopes = (scopes1: string | undefined, scopes2: string | undefined): string =>
  [...new Set([...splitScopes(scopes1), ...splitScopes(scopes2)])].join(' ');

/**
 * The scope a stored token is keyed on: the scope that was asked for when it was saved
 * (`requestedScope`), falling back to what was granted when the two are the same or the token
 * was saved without one.
 *
 * Keying on the request is what makes a trimmed grant cacheable. Auth0 answers a request for a
 * scope the caller is not entitled to with a success and a narrower `scope`, so looking the token
 * up by its granted scope would miss for ever and request a new token on every call.
 */
export const cacheKeyScope = (tokenSet: { scope: string | undefined; requestedScope?: string }): string | undefined =>
  tokenSet.requestedScope ?? tokenSet.scope;

// The shape of a `state` from `crypto.randomUUID()`, the only `state` the SDK generates for a transaction.
const GENERATED_STATE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The length of a `state` the SDK generates for a transaction. */
export const GENERATED_STATE_LENGTH = 36;

/** Whether `value` has the shape of a `state` the SDK generates for a transaction. */
export const isGeneratedState = (value: string): boolean => GENERATED_STATE.test(value);
