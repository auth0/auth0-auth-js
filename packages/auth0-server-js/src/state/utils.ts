import type {
  AccessTokenForConnectionOptions,
  CompleteLoginOptions,
  ConnectionTokenSet,
  InternalStateData,
  StateData,
  TokenSet,
  UserClaims,
} from '../types.js';
import { TokenResponse } from '@auth0/auth0-auth-js';
import { SessionExpiredError } from '../errors.js';
import { cacheKeyScope, compareScopes, mergeScopes, normalizeDomain, splitScopes } from '../utils.js';

/**
 * Negative leeway (in seconds) applied to the `session_expiry` ceiling to absorb
 * clock skew between the SDK and the Auth0 platform. The session is treated as
 * expired slightly BEFORE the wall-clock ceiling, never after.
 */
export const SESSION_EXPIRY_LEEWAY = 30;

/**
 * Upper bound (exclusive) for a value to be accepted as a Unix timestamp in seconds.
 *
 * `1e10` (10,000,000,000) is the year ~2286 — far beyond any real session ceiling, yet well below
 * a millisecond timestamp for the current era (`Date.now()` is ~1.7e12). This lets us reject a
 * `session_expiry` (or `iat`) that was mistakenly provided in milliseconds: such a value would
 * otherwise look like a valid far-future seconds timestamp and silently disable the ceiling.
 * Since `session_expiry` can be set by a customer Post-Login Action, a milliseconds mix-up is a
 * realistic input, not just a platform glitch. The threshold matches the cross-SDK convention.
 */
export const MAX_PLAUSIBLE_UNIX_SECONDS = 1e10;

/**
 * Returns whether a value is a plausible Unix timestamp in seconds: a positive integer below the
 * milliseconds range. Used to reject values mistakenly expressed in milliseconds.
 */
function isPlausibleUnixSeconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 && value < MAX_PLAUSIBLE_UNIX_SECONDS;
}

/**
 * Reads the IPSIE `session_expiry` claim (absolute Unix seconds) from ID token claims.
 *
 * Fail-open by design: returns `undefined` (meaning "no ceiling") unless the value is a plausible
 * Unix-seconds timestamp (positive integer below the milliseconds range). A missing or malformed
 * claim MUST NEVER be treated as an already-expired session — a platform glitch must not lock out
 * every enterprise user. A value in milliseconds is rejected rather than accepted as a far-future
 * ceiling (which would silently disable enforcement).
 *
 * @param claims The decoded ID token claims, or undefined.
 * @returns The ceiling in Unix seconds, or undefined when absent/invalid.
 */
export function extractSessionExpiry(claims: TokenResponse['claims'] | undefined): number | undefined {
  const value = claims?.session_expiry;
  return isPlausibleUnixSeconds(value) ? value : undefined;
}

/**
 * Returns whether the `session_expiry` ceiling has been reached, applying the negative leeway.
 *
 * @param sessionExpiresAt The stored ceiling in Unix seconds, or undefined for "no ceiling".
 * @param nowSeconds Optional current time in Unix seconds (defaults to now). Injectable for tests.
 * @returns `true` when the session must be treated as expired; `false` when there is no ceiling
 *          or it has not yet been reached.
 */
export function isSessionExpiryReached(sessionExpiresAt: number | undefined, nowSeconds?: number): boolean {
  if (sessionExpiresAt === undefined) {
    return false;
  }
  const now = nowSeconds ?? Math.floor(Date.now() / 1000);
  return now >= sessionExpiresAt - SESSION_EXPIRY_LEEWAY;
}

/**
 * Creates an updated token set object from the token endpoint response
 * @param audience The audience for which the token was requested
 * @param response The response from the token endpoint
 * @returns Updated token set object
 */
export const createUpdatedTokenSet = (audience: string, response: TokenResponse) => ({
  audience,
  accessToken: response.accessToken,
  scope: response.scope,
  expiresAt: response.expiresAt,
  ...(response.tokenType !== undefined && { tokenType: response.tokenType }),
});

/**
 * Finds the stored token set for an audience and the scope asked for, as nextjs-auth0 does: the
 * scope that was asked for when the token was saved (see {@link cacheKeyScope}) must contain every
 * scope asked for now. Without a scope, any token set for the audience matches.
 *
 * When several match, the best one is, in order: not expired, has a granted scope (a token without
 * one says nothing about what it carries), has the fewest scopes in its key, stored first.
 *
 * @param tokenSets The token sets held in the session.
 * @param audience The audience of the token.
 * @param scope The scope asked for.
 * @param bufferSeconds The `tokenRefreshBuffer`: a token that expires within this many seconds does not count as not expired.
 * @returns The index of the best match, or -1 when none matches.
 */
export function findTokenSetIndex(
  tokenSets: TokenSet[],
  audience: string,
  scope: string | undefined,
  bufferSeconds = 0
): number {
  // A token inside the buffer is about to be refreshed, so it does not count as valid: a token with more time left wins.
  const now = Date.now() / 1000 + bufferSeconds;
  const rank = (tokenSet: TokenSet) => [
    tokenSet.expiresAt > now ? 0 : 1,
    tokenSet.scope ? 0 : 1,
    new Set(splitScopes(cacheKeyScope(tokenSet))).size,
  ];

  const matches = tokenSets
    .map((tokenSet, index) => ({ index, rank: rank(tokenSet), tokenSet }))
    .filter(
      ({ tokenSet }) => tokenSet.audience === audience && (!scope || compareScopes(cacheKeyScope(tokenSet), scope))
    );

  // `sort` is stable, so among equal ranks the token set stored first wins.
  matches.sort((a, b) => a.rank.map((value, i) => value - (b.rank[i] ?? 0)).find((diff) => diff !== 0) ?? 0);

  return matches[0]?.index ?? -1;
}

/**
 * Saves the token of a token endpoint response into the token sets, keyed as nextjs-auth0 keys it: on the
 * scope that was asked for, stored as `requestedScope` when it differs from the granted scope.
 *
 * 1. A token set found for the asked scope (see {@link findTokenSetIndex}) is replaced in place. Its key is
 *    merged with the asked scope only when the new token kept every scope the old one was granted; a
 *    narrower token is keyed on the asked scope alone, so the key never claims a scope the token lost.
 * 2. Otherwise a token set for the audience with the same granted scope (as a set) is replaced in place and
 *    the two keys are merged, so asks that Auth0 answers in the same way share one token set. Skipped when
 *    the response has no scope, which says nothing about what was granted.
 * 3. Otherwise the token set is appended.
 *
 * Without an asked scope, step 1 is skipped and step 2 keeps the key of the token set it replaces.
 *
 * @param tokenSets The token sets held in the session.
 * @param audience The audience of the token.
 * @param response The response from the token endpoint.
 * @param requestedScope The scope asked for, if known.
 * @returns The updated token sets.
 */
export function upsertTokenSet(
  tokenSets: TokenSet[],
  audience: string,
  response: TokenResponse,
  requestedScope?: string
): TokenSet[] {
  const withKey = (key: string | undefined): TokenSet => {
    const tokenSet = createUpdatedTokenSet(audience, response);
    return key && !compareScopes(key, response.scope, { strict: true }) ? { ...tokenSet, requestedScope: key } : tokenSet;
  };
  const replaceAt = (index: number, tokenSet: TokenSet) => tokenSets.map((existing, i) => (i === index ? tokenSet : existing));

  if (requestedScope) {
    // The token set saved for exactly this ask is the one to replace. Only without one is the best token set that
    // covers the ask replaced: picking that first would let a narrower token overwrite a valid wider one.
    const sameKey = tokenSets.filter(
      (tokenSet) =>
        tokenSet.audience === audience && compareScopes(cacheKeyScope(tokenSet), requestedScope, { strict: true })
    );
    const index =
      sameKey.length > 0
        ? tokenSets.indexOf(sameKey[findTokenSetIndex(sameKey, audience, undefined)]!)
        : findTokenSetIndex(tokenSets, audience, requestedScope);
    if (index !== -1) {
      const existing = tokenSets[index]!;
      // Without a granted scope in the response there is nothing to tell that the new token kept the old one's scopes,
      // so its key is only what was asked now.
      const keptScopes = !!response.scope && compareScopes(response.scope, existing.scope);
      return replaceAt(index, withKey(keptScopes ? mergeScopes(cacheKeyScope(existing), requestedScope) : requestedScope));
    }
  }

  const index = tokenSets.findIndex(
    (tokenSet) =>
      tokenSet.audience === audience &&
      (response.scope
        ? compareScopes(tokenSet.scope, response.scope, { strict: true })
        : // Nothing asked and nothing granted: replace the token set that records neither, as before.
          !requestedScope && !cacheKeyScope(tokenSet))
  );
  if (index !== -1) {
    const existing = tokenSets[index]!;
    return replaceAt(
      index,
      withKey(requestedScope ? mergeScopes(cacheKeyScope(existing), requestedScope) : existing.requestedScope)
    );
  }

  return [...tokenSets, withKey(requestedScope)];
}

/**
 * Returns whether a `session_expiry` ceiling is already in the past at login — i.e. the session
 * would be born expired and MUST NOT be persisted (the caller should throw `SessionExpiredError`).
 *
 * Compares the ceiling against the ID token `iat` (issued-at), or the current time when `iat` is
 * absent, applying the same negative leeway as {@link isSessionExpiryReached}. `iat` is only
 * trusted when it is a plausible Unix-seconds value; an absent or malformed `iat` (e.g.
 * milliseconds) falls back to now, so a bad `iat` cannot itself manufacture a false lockout.
 *
 * This is enforced at the login sites (interactive login, backchannel login, MFA verify, passkey login) rather
 * than inside {@link updateStateData}, so the ceiling is only ever derived from a genuine
 * authentication event — never re-derived from a refresh-token response.
 *
 * Companion to {@link isSessionExpiryReached}: that one gates *reads* of an already-stored session
 * against the current wall clock (`now`), whereas this one gates *login* against the token's `iat`,
 * so a token minted with an already-past ceiling is rejected before it is ever persisted.
 *
 * @param sessionExpiresAt The extracted ceiling in Unix seconds, or undefined for "no ceiling".
 * @param issuedAt The ID token `iat` claim, if present.
 * @returns `true` when the ceiling is already reached at login; `false` when there is no ceiling.
 */
export function isSessionExpiryInPast(sessionExpiresAt: number | undefined, issuedAt?: number): boolean {
  if (sessionExpiresAt === undefined) {
    return false;
  }
  const reference = isPlausibleUnixSeconds(issuedAt) ? issuedAt : Math.floor(Date.now() / 1000);
  return sessionExpiresAt <= reference + SESSION_EXPIRY_LEEWAY;
}

/**
 * Reads the IPSIE `session_expiry` ceiling of a login and rejects the login when the ceiling is
 * already in the past (see {@link isSessionExpiryInPast}).
 *
 * Shared by {@link applySessionExpiryAtLogin} and the Enterprise Connect login, which saves no
 * session but must not hand an already-expired login to the application either.
 *
 * @param claims The decoded ID token claims from the authentication response.
 * @returns The ceiling in Unix seconds, or undefined when absent/invalid.
 * @throws {SessionExpiredError} When the ceiling is at or before the issued-at time.
 */
export function checkSessionExpiryAtLogin(claims: TokenResponse['claims']): number | undefined {
  const sessionExpiresAt = extractSessionExpiry(claims);

  if (isSessionExpiryInPast(sessionExpiresAt, claims?.iat)) {
    throw new SessionExpiredError(
      'The upstream identity provider session_expiry is at or before the issued-at time; refusing to create an already-expired session.'
    );
  }

  return sessionExpiresAt;
}

/**
 * Stamps the IPSIE `session_expiry` ceiling onto freshly-built login state.
 *
 * Call this ONLY at the login sites (every login: interactive, backchannel, passwordless, magic link, custom token
 * exchange, passkey, MFA verify) — i.e.
 * with the state produced by {@link updateStateData} from a genuine authentication response.
 * It must NOT be called on the refresh path: the ceiling is write-once per authentication and
 * preserved unchanged across refreshes (see {@link updateStateData}).
 *
 * Behavior:
 * - Extracts the ceiling from the response claims (rejecting malformed/millisecond values).
 * - Throws {@link SessionExpiredError} when the ceiling is already in the past at login, so a
 *   born-expired session is never persisted.
 * - Returns the state with `sessionExpiresAt` set to the extracted value. On a re-login this
 *   overwrites any preserved ceiling — including clearing it (to `undefined`) when the new login
 *   is through a connection that asserts no ceiling — so the value always reflects the most
 *   recent authentication event.
 *
 * @param stateData The login state to stamp (from {@link updateStateData}).
 * @param claims The decoded ID token claims from the authentication response.
 * @returns The state data with `sessionExpiresAt` reflecting this login.
 * @throws {SessionExpiredError} When the ceiling is at or before the issued-at time.
 */
export function applySessionExpiryAtLogin(stateData: StateData, claims: TokenResponse['claims']): StateData {
  return { ...stateData, sessionExpiresAt: checkSessionExpiryAtLogin(claims) };
}

/**
 * Runs the `beforeSessionSaved` hook of a login without a redirect callback (see {@link CompleteLoginOptions}),
 * when one is passed. Call it with the fully built login state, right before the state store write.
 *
 * Not wrapped: an error thrown by the hook reaches the caller unchanged, so the caller saves nothing.
 *
 * @param stateData The login state, as it would be saved without a hook.
 * @param tokenEndpointResponse The response of the login's token request, for the hook's context.
 * @param options The login options of the caller.
 * @returns The state the hook returned, or `stateData` when there is no hook.
 */
export async function runBeforeSessionSaved(
  stateData: StateData,
  tokenEndpointResponse: TokenResponse,
  options?: CompleteLoginOptions,
  previousStateData?: StateData
): Promise<StateData> {
  if (!options?.beforeSessionSaved) {
    return stateData;
  }

  return options.beforeSessionSaved(stateData, {
    idTokenClaims: tokenEndpointResponse.claims as Record<string, unknown> | undefined,
    authorizationDetails: tokenEndpointResponse.authorizationDetails,
    ...(previousStateData && { previousStateData }),
  });
}

/**
 * The claims that describe the login that started the session, rather than who the user is: how the user
 * authenticated (`sid`, `auth_time`, `amr`, `acr`, `nonce` and `session_expiry`) and on whose behalf the session runs
 * (`act`).
 *
 * A refresh-token grant is not a new login, so the session keeps the values it has from the login. Auth0 does not
 * repeat `amr`, `acr` and `nonce` in the ID token of a refresh, and a Post-Login Action can set `session_expiry` on it.
 * Neither must change what the session says about its login.
 *
 * A claim that starts describing the login, rather than the user, has to be added to this list, or a refresh will
 * overwrite it. `session_expiry` is the same claim that {@link applySessionExpiryAtLogin} reads at login.
 */
const LOGIN_CLAIMS: readonly string[] = ['sid', 'auth_time', 'amr', 'acr', 'nonce', 'session_expiry', 'act'];

/**
 * Builds the session user after a refresh-token grant: the stored user, with each claim of the refreshed ID token
 * written over it, so profile changes in Auth0 show up. A claim the ID token does not carry keeps its stored value.
 * The claims of an ID token follow the scope of the request (no `email` claim without the `email` scope), so a missing
 * claim does not say that the user lost it, and a refresh that asks for less than the login never removes one. A claim
 * that is removed in Auth0 therefore stays until the next login.
 *
 * The login claims are the exception: they only come from the user that is already in the session, so a refresh keeps
 * them as they are and never adds one that the session does not have.
 *
 * @param existingUser The user stored in the session.
 * @param claims The claims of the ID token returned by the refresh-token grant.
 * @returns The user to store in the session.
 */
function userAfterRefresh(existingUser: UserClaims, claims: UserClaims): UserClaims {
  const user: UserClaims = { ...existingUser, ...claims };

  for (const claim of LOGIN_CLAIMS) {
    if (claim in existingUser) {
      user[claim] = existingUser[claim];
    } else {
      delete user[claim];
    }
  }

  return user;
}

/**
 * Puts the token set of a login first and removes every other token set for its audience, whatever its scope.
 *
 * A login is a new authentication, so an older token set for the same audience can carry an older assurance (it was
 * issued before a step-up) or an older consent. Kept, it can be served instead of the new one: a lookup prefers the
 * token set with the fewest scopes, and the older one often has fewer. Token sets for other audiences are kept.
 *
 * The key of a removed token set (see {@link cacheKeyScope}) is merged into the key of the new one only when the new
 * token was granted every scope the removed one was granted, so a later call for that key is still a cache hit. When
 * the new token was granted less, merging would make its key claim a scope it does not have, and a cache hit would
 * then serve a token without it. That token set is removed without a merge, and the next call for its scope refreshes.
 *
 * @param tokenSets The token sets after the upsert of the login's response.
 * @param loginTokenSet The token set of the login, one of `tokenSets`.
 * @returns The token sets, with the login's first.
 */
export function supersedeTokenSets(tokenSets: TokenSet[], loginTokenSet: TokenSet): TokenSet[] {
  const others = tokenSets.filter((tokenSet) => tokenSet !== loginTokenSet);
  const superseded = others.filter((tokenSet) => tokenSet.audience === loginTokenSet.audience);

  const key = superseded
    // Only a reported granted scope tells that the new token covers the old one's; without one, nothing is merged.
    .filter((tokenSet) => !!loginTokenSet.scope && compareScopes(loginTokenSet.scope, tokenSet.scope))
    .reduce<string | undefined>(
      (merged, tokenSet) => mergeScopes(merged, cacheKeyScope(tokenSet)) || undefined,
      cacheKeyScope(loginTokenSet)
    );

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { requestedScope, ...granted } = loginTokenSet;
  const keyed: TokenSet =
    key && !compareScopes(key, granted.scope, { strict: true }) ? { ...granted, requestedScope: key } : granted;

  return [keyed, ...others.filter((tokenSet) => tokenSet.audience !== loginTokenSet.audience)];
}

/**
 * Whether a login on `loginDomain` is on another domain than the session stored for `sessionDomain`. A domain that is
 * not known, such as a session saved before the domain was stored, or one that cannot be read, is not a mismatch, as
 * for `sub` and `iss`.
 */
function isOtherDomain(sessionDomain: string | undefined, loginDomain: string | undefined): boolean {
  if (!sessionDomain || !loginDomain) {
    return false;
  }

  try {
    // Both are normalized by the client already, with the path when `keepDomainPath` is set. Keep the path here, so two
    // issuers on one host are two domains, as they are for the session.
    return normalizeDomain(sessionDomain, true) !== normalizeDomain(loginDomain, true);
  } catch {
    return false;
  }
}

/**
 * Utility function to update the state with a new response from the token endpoint
 *
 * A login (`context.login`) puts its token set first, so `tokenSets[0]` is always the latest login, and removes every
 * older token set for its audience (see {@link supersedeTokenSets}). A refresh updates its token set in place, or
 * appends it when it is new, and keeps the others.
 *
 * @param audience The audience the token endpoint response is stored under
 * @param stateData The existing state data to update, or undefined if no state data available.
 * @param tokenEndpointResponse The response from the token endpoint.
 * The audience of the session's refresh token (`internal.refreshTokenAudience`) is written with every refresh token
 * the response carries, and only when it is known: a login records its own audience, and a refresh records the
 * `context.refreshTokenAudience` it was given. A write that cannot tell (a refresh of a session without a known
 * audience, or MFA verify) clears it, so a guess is never recorded. A response without a refresh token keeps both the
 * refresh token and its audience.
 *
 * @param audience The audience the token endpoint response is stored under
 * @param stateData The existing state data to update, or undefined if no state data available.
 * @param tokenEndpointResponse The response from the token endpoint.
 * @param context `domain`: the domain of the request. `login`: the response completes a login, not a refresh.
 * @param context.requestedScope The scope asked for, saved with the token (see {@link upsertTokenSet}).
 * @param context.refreshTokenAudience For a refresh, the known audience of the refresh token it sent (see
 *                {@link getRefreshTokenAudience}); it is recorded with a new refresh token the response carries.
 * @param context.syncUser `true` when the response comes from a refresh-token grant: the user of the session then takes the
 *                claims of the refreshed ID token, so it does not go stale, and keeps the claims the ID token does not
 *                carry (see {@link userAfterRefresh}). Other responses leave the user of an existing session as it is.
 *                `login` is `true` when the response completes a login, not a refresh. A login is a new authentication,
 *                so when it merges into an existing session for the same user it takes the identity fields (`user`,
 *                `internal.sid` and `internal.createdAt`) from the new ID token instead of keeping the old ones, and a
 *                change of organization (`org_id`) or of domain starts a fresh session, like a `sub` or `iss` mismatch
 *                does, so that tokens issued in the previous organization or by the previous domain are not carried
 *                into the new one. Token sets for other audiences are kept, and those for the login's audience are
 *                replaced by the login's (see {@link supersedeTokenSets}). A login without an ID token has no identity to take, so the session keeps the one
 *                it has.
 * @returns Updated state data.
 */
export function updateStateData(
  audience: string,
  stateData: StateData | undefined,
  tokenEndpointResponse: TokenResponse,
  context?: {
    domain?: string;
    login?: boolean;
    requestedScope?: string;
    refreshTokenAudience?: string;
    syncUser?: boolean;
  }
): StateData {
  const knownAudience = context?.login ? audience : context?.refreshTokenAudience;

  // If we already have a session and the new token belongs to a different user (iss or sub mismatch),
  // wipe the existing state to start a fresh session. This handles the case where a user logs in
  // as a different user without explicitly logging out first.
  if (stateData && tokenEndpointResponse.claims) {
    const newSub = tokenEndpointResponse.claims.sub;
    const newIss = tokenEndpointResponse.claims.iss;
    const existingSub = stateData.user?.sub;
    const existingIss = stateData.user?.iss;

    const subMismatch = newSub !== undefined && existingSub !== undefined && newSub !== existingSub;
    const issMismatch = newIss !== undefined && existingIss !== undefined && newIss !== existingIss;
    // Only a login can change organization. A refresh keeps the organization of the session it belongs to. The stored
    // side is `user.org_id`, which a login hook can remove, and a custom token exchange has no `org_id` in its ID
    // token; both limits are documented in EXAMPLES ("Logging in again without logging out").
    const orgMismatch = context?.login === true && tokenEndpointResponse.claims.org_id !== stateData.user?.org_id;

    if (subMismatch || issMismatch || orgMismatch) {
      stateData = undefined;
    }
  }

  // A login on another domain starts a fresh session too. The tokens of the session were issued by the other domain,
  // and the APIs of this one reject them. `iss` does not always catch it: the stored user can have no `iss` (an app can
  // remove it in `beforeSessionSaved`). A refresh always runs on the domain of its session, so only a login is checked.
  if (stateData && context?.login === true && isOtherDomain(stateData.domain, context.domain)) {
    stateData = undefined;
  }

  if (stateData) {
    let tokenSets = upsertTokenSet(stateData.tokenSets, audience, tokenEndpointResponse, context?.requestedScope);

    if (context?.login) {
      // The latest login goes first, and it replaces every older token set for its audience. The upsert creates exactly
      // one new token set object, the one of this response.
      const loginTokenSet = tokenSets.find((tokenSet) => !stateData.tokenSets.includes(tokenSet));
      if (loginTokenSet) {
        tokenSets = supersedeTokenSets(tokenSets, loginTokenSet);
      }
    }

    const claims = tokenEndpointResponse.claims;
    let user = stateData.user;
    let internal = stateData.internal;

    if (claims && context?.login) {
      // A login is a new authentication: the identity of the session comes from its ID token (see `context.login`).
      user = claims;
      internal = { ...internal, sid: claims.sid as string, createdAt: Math.floor(Date.now() / 1000) };
    } else if (claims && context?.syncUser && user) {
      // A refresh brings a new ID token with the current profile of the user, so the user follows it, like `idToken`
      // does. Without an ID token (no `openid` scope) there are no claims, and without a user there is nothing to keep
      // in sync. In both cases the user stays as it is, so a refresh never gives a session without a user a user.
      user = userAfterRefresh(user, claims);
    }

    // The `session_expiry` ceiling is intentionally NOT derived here. It is stamped once at the
    // login sites (every login: interactive, backchannel, passwordless, magic link, custom token exchange, passkey, MFA verify) and preserved across every
    // refresh via the `...stateData` spread below. A refresh-token grant must never overwrite the
    // ceiling — even when a Post-Login Action stamps `session_expiry` on the refreshed ID token —
    // because that would let the session outlive the bound asserted at the original login.
    return {
      ...stateData,
      user,
      // The record of the refresh token's audience is written with every refresh token the response carries.
      internal: tokenEndpointResponse.refreshToken
        ? withRefreshTokenAudience(internal, tokenEndpointResponse.refreshToken, knownAudience)
        : internal,
      idToken: tokenEndpointResponse.idToken ?? stateData.idToken,
      refreshToken: tokenEndpointResponse.refreshToken ?? stateData.refreshToken,
      tokenSets,
      domain: context?.domain ?? stateData.domain,
    };
  } else {
    const user = tokenEndpointResponse.claims;
    return {
      user,
      idToken: tokenEndpointResponse.idToken,
      refreshToken: tokenEndpointResponse.refreshToken,
      tokenSets: upsertTokenSet([], audience, tokenEndpointResponse, context?.requestedScope),
      domain: context?.domain,
      internal: withRefreshTokenAudience(
        { sid: user?.sid as string, createdAt: Math.floor(Date.now() / 1000) },
        tokenEndpointResponse.refreshToken,
        knownAudience
      ),
    };
  }
}

/**
 * A short fingerprint of a refresh token (32-bit FNV-1a, hex). It only tells whether `refreshToken` is still the token
 * `refreshTokenAudience` was recorded for. It is not a secret: the session holding it also holds the token.
 *
 * @param refreshToken The refresh token.
 * @returns The fingerprint.
 */
export function fingerprintRefreshToken(refreshToken: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < refreshToken.length; i++) {
    hash ^= refreshToken.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

/**
 * Records the audience of a refresh token written to the session, or clears it when the audience is not known.
 */
function withRefreshTokenAudience(
  internal: InternalStateData,
  refreshToken: string | undefined,
  audience: string | undefined
): InternalStateData {
  const next: InternalStateData = { ...internal };
  delete next.refreshTokenAudience;
  delete next.refreshTokenFingerprint;
  if (refreshToken && audience) {
    next.refreshTokenAudience = audience;
    next.refreshTokenFingerprint = fingerprintRefreshToken(refreshToken);
  }
  return next;
}

/**
 * The known audience of the session's refresh token: the one a refresh that sends no audience is issued for. It is
 * `undefined` when the session has none recorded, or when the refresh token was replaced without updating it (by an
 * older SDK, an app's `updateSession`, or a hook), which the fingerprint detects.
 *
 * @param stateData The session.
 * @returns The audience label of the refresh token, or `undefined` when it is not known.
 */
export function getRefreshTokenAudience(stateData: StateData | undefined): string | undefined {
  const audience = stateData?.internal?.refreshTokenAudience;
  const fingerprint = stateData?.internal?.refreshTokenFingerprint;
  if (!audience || !stateData?.refreshToken || fingerprint !== fingerprintRefreshToken(stateData.refreshToken)) {
    return undefined;
  }
  return audience;
}

/**
 * Whether a cached connection token set belongs to the requested connection account. "No hint" is
 * its own key, not a wildcard: a call without `loginHint` matches only entries without one, so it
 * never returns, or overwrites, the token of an account selected by a hint. Sessions written before
 * hints existed have none, so unhinted calls still match them.
 */
export function matchesConnectionTokenSet(tokenSet: ConnectionTokenSet, options: AccessTokenForConnectionOptions) {
  return (
    tokenSet.connection === options.connection &&
    (options.loginHint ? tokenSet.loginHint === options.loginHint : !tokenSet.loginHint)
  );
}

export function updateStateDataForConnectionTokenSet(
  options: AccessTokenForConnectionOptions,
  stateData: StateData,
  tokenEndpointResponse: TokenResponse
) {
  const existing = stateData.connectionTokenSets ?? [];
  const index = existing.findIndex((tokenSet) => matchesConnectionTokenSet(tokenSet, options));

  const connectionTokenSet: ConnectionTokenSet = {
    connection: options.connection,
    ...(options.loginHint && { loginHint: options.loginHint }),
    accessToken: tokenEndpointResponse.accessToken,
    scope: tokenEndpointResponse.scope,
    expiresAt: tokenEndpointResponse.expiresAt,
  };

  // Only the matched entry is replaced; replacing every entry of the connection would collapse
  // distinct accounts into one.
  const connectionTokenSets =
    index === -1
      ? [...existing, connectionTokenSet]
      : existing.map((tokenSet, i) => (i === index ? connectionTokenSet : tokenSet));

  return {
    ...stateData,
    connectionTokenSets,
  };
}
