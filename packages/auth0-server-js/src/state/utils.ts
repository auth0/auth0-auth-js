import type { AccessTokenForConnectionOptions, ConnectionTokenSet, StateData, UserClaims } from '../types.js';
import { TokenResponse } from '@auth0/auth0-auth-js';
import { SessionExpiredError } from '../errors.js';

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
const MAX_PLAUSIBLE_UNIX_SECONDS = 1e10;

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
});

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
 * Call this ONLY at the login sites (interactive login, backchannel login, MFA verify, passkey login) — i.e.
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
 * Builds the session user after a refresh-token grant: the claims of the refreshed ID token, so profile changes in
 * Auth0 show up, except for the login claims. Those only come from the user that is already in the session, so a
 * refresh keeps them as they are and never adds one that the session does not have.
 *
 * @param existingUser The user stored in the session.
 * @param claims The claims of the ID token returned by the refresh-token grant.
 * @returns The user to store in the session.
 */
function userAfterRefresh(existingUser: UserClaims, claims: UserClaims): UserClaims {
  const user: UserClaims = { ...claims };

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
 * Utility function to update the state with a new response from the token endpoint
 * @param audience The audience of the token endpoint response
 * @param stateData The existing state data to update, or undefined if no state data available.
 * @param tokenEndpointResponse The response from the token endpoint.
 * @param context Optional context. `domain` is the Auth0 domain the response came from. `syncUser` is `true` when the
 *                response comes from a refresh-token grant for the token set of the login: the user of the session then
 *                follows the claims of the refreshed ID token, so it does not go stale. Other responses leave the user
 *                of an existing session as it is.
 * @returns Updated state data.
 */
export function updateStateData(
  audience: string,
  stateData: StateData | undefined,
  tokenEndpointResponse: TokenResponse,
  context?: { domain?: string; syncUser?: boolean }
): StateData {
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

    if (subMismatch || issMismatch) {
      stateData = undefined;
    }
  }

  if (stateData) {
    const isNewTokenSet = !stateData.tokenSets.some(
      (tokenSet) => tokenSet.audience === audience && tokenSet.scope === tokenEndpointResponse.scope
    );

    const tokenSets = isNewTokenSet
      ? [...stateData.tokenSets, createUpdatedTokenSet(audience, tokenEndpointResponse)]
      : stateData.tokenSets.map((tokenSet) =>
          tokenSet.audience === audience && tokenSet.scope === tokenEndpointResponse.scope
            ? createUpdatedTokenSet(audience, tokenEndpointResponse)
            : tokenSet
        );

    // A refresh brings a new ID token with the current profile of the user, so the user follows it, like `idToken`
    // does. Without an ID token (no `openid` scope) there are no claims, and without a user there is nothing to keep
    // in sync. In both cases the user stays as it is, so a refresh never gives a session without a user a user.
    const user =
      context?.syncUser && stateData.user && tokenEndpointResponse.claims
        ? userAfterRefresh(stateData.user, tokenEndpointResponse.claims)
        : stateData.user;

    // The `session_expiry` ceiling is intentionally NOT derived here. It is stamped once at the
    // login sites (interactive login, backchannel login, MFA verify, passkey login) and preserved across every
    // refresh via the `...stateData` spread below. A refresh-token grant must never overwrite the
    // ceiling — even when a Post-Login Action stamps `session_expiry` on the refreshed ID token —
    // because that would let the session outlive the bound asserted at the original login.
    return {
      ...stateData,
      user,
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
      tokenSets: [createUpdatedTokenSet(audience, tokenEndpointResponse)],
      domain: context?.domain,
      internal: {
        sid: user?.sid as string,
        createdAt: Math.floor(Date.now() / 1000),
      },
    };
  }
}

/**
 * Builds the session for a login: like {@link updateStateData}, but a login is a new authentication,
 * so when it merges into an existing session for the same user it refreshes the identity fields
 * (`user`, `internal.sid`, `internal.createdAt`) from the new ID token instead of keeping the old ones.
 * Token sets for other audiences are kept, as before.
 *
 * A change of organization (`org_id`) starts a fresh session, like a `sub`/`iss` mismatch does, so
 * tokens issued in the previous organization's context are not carried into the new one.
 *
 * Refresh paths (`getAccessToken`, session-transfer actor refresh) use {@link updateStateData}, which keeps
 * `internal.sid` and `internal.createdAt`, and takes the user claims of a refresh from the refreshed ID token
 * while keeping the claims about the login that started the session.
 */
export function updateStateDataAtLogin(
  audience: string,
  stateData: StateData | undefined,
  tokenEndpointResponse: TokenResponse,
  context?: { domain?: string }
): StateData {
  const claims = tokenEndpointResponse.claims;

  if (stateData && claims && claims.org_id !== stateData.user?.org_id) {
    stateData = undefined;
  }

  const updated = updateStateData(audience, stateData, tokenEndpointResponse, context);

  return {
    ...updated,
    user: claims ?? updated.user,
    internal: {
      ...updated.internal,
      sid: claims ? (claims.sid as string) : updated.internal.sid,
      createdAt: Math.floor(Date.now() / 1000),
    },
  };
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
